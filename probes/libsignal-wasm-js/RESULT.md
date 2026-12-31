# libsignal (pinned rev) on wasm32 with the `wasm_js` Web Crypto backend — probe result

> 实测时间：2026-12-31
> 工具链：`rustc 1.98.0 (88d9e12ae 2026-08-18)`、`cargo 1.98.0 (797e8a9bc 2026-08-05)`，
> target `wasm32-unknown-unknown`；`wasm-bindgen-cli 0.2.131`（与 crate 侧 `wasm-bindgen = "=0.2.131"` 精确一致）；
> Node v26.4.0；Chrome 159.0.8154.113（`--headless=new`）。
> 固定依赖：`libsignal-protocol = { git = "https://github.com/signalapp/libsignal", rev = "8e12b1526f34313ca1d5a59dcea355e47caecde8" }`，
> `spqr` 由 libsignal 固定为 tag `v1.7.1` → commit `9b848ebbdc8d27571859806d2d55a56206d95dd3`。
> 随机源：getrandom **`wasm_js`** 后端（同时覆盖依赖图中的 0.3.4 与 0.4.4）→ wasm-bindgen →
> 浏览器 `globalThis.crypto.getRandomValues`（Web Crypto CSPRNG）。

## 结论

**DEC-32 指定的 Web 生产随机源路径在固定 commit 的官方 libsignal 上构建通过，并在 Node 与真实 Chrome 中
真实执行 PQXDH 建链 + 双向消息加解密；Web Crypto 不可用时明确失败，无任何弱随机源回退。**

本探针是 DEC-32 的取证产物，`../libsignal-wasm`（`custom` 后端 + 宿主 import `e2ee_host`）
**仅作可行性证据，不得作为生产路径**；DEC-32 禁止 `custom` 与 `wasm_js` 两套生产路径并存。

上游官方仍不支持 wasm32：在固定 rev 仓库中检索不到任何 wasm32 / wasm-bindgen 适配代码。
该能力依赖本项目维护的构建配置，属于项目自担风险的结论，不是上游承诺。

## 构建命令与输出

```powershell
cd e2ee-crypto-core/probes/libsignal-wasm-js
# 不设置任何 getrandom_backend cfg（CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUSTFLAGS 必须为空）
cargo generate-lockfile --offline
cargo build --release --locked --offline --target wasm32-unknown-unknown
wasm-bindgen --target web --out-dir pkg --out-name libsignal_wasm_js_probe \
  target/wasm32-unknown-unknown/release/libsignal_wasm_js_probe.wasm
```

```text
Locking 186 packages to latest compatible versions
Finished `release` profile [optimized] target(s) in 41.17s
wasm-build-exit=0
bindgen-exit=0
```

产物 `pkg/libsignal_wasm_js_probe_bg.wasm` = 1,567,686 字节（未压缩）。

宿主目标同样构建通过，证明目标限定依赖不影响 Native：

```text
cargo build --release --locked --offline     # x86_64-pc-windows-gnu
Finished `release` profile [optimized] target(s) in 40.38s
native-build-exit=0
```

## 运行时实测

Node v26.4.0（`node verify_node.mjs`）：

```json
{"result":0,"rngCalls":107,"rngBytes":832,"importModules":["./libsignal_wasm_js_probe_bg.js"],
 "randomImports":["__wbg_getRandomValues_5d8c030b527203a6"],"forbiddenExports":[],"forbiddenImports":[],
 "ok":true,"status":"LIBSIGNAL_WASM_JS_OK"}
```

真实 Chrome 159 headless（`node run_browser.mjs`，本地 http 服务 127.0.0.1 随机端口）：

```text
CHROME_EXIT=0
BROWSER_RESULT: {"result":0,"rngCalls":107,"rngBytes":832,"ok":true}
```

`probe_libsignal_roundtrip` 在 wasm 内生成 identity / pre-key / Kyber1024 key，建立 PQXDH 会话，
Alice→Bob 与 Bob→Alice 加解密并校验明文，成功返回 0。107 次随机请求（共 832 字节）全部由
Web Crypto `crypto.getRandomValues` 提供（脚本对 `globalThis.crypto.getRandomValues` 计数）。

负面验证（`node verify_no_fallback.mjs`）：把 `crypto.getRandomValues` 换成抛错函数后，

```json
{"calls":1,"result":null,"threw":"unreachable","ok":true,"status":"NO_FALLBACK_OK"}
```

即在**第一次**随机请求处即以 wasm trap 明确失败，不返回 0，也没有任何弱随机源回退路径。

## 断言项

| 断言 | 结果 |
|---|---|
| 模块**不导出** `__getrandom_v03_custom`（`custom` 后端钩子） | 通过（`forbiddenExports: []`） |
| 模块**不导入** `e2ee_host`（旧探针的宿主随机源 import） | 通过（`forbiddenImports: []`） |
| 模块导入表**含** Web Crypto 绑定 | 通过（`__wbg_getRandomValues_5d8c030b527203a6`） |
| 随机请求确实到达 `crypto.getRandomValues` | 通过（107 次 / 832 字节） |
| Web Crypto 不可用时明确失败、不回退 | 通过（`unreachable` trap） |

## 依赖树与 feature 核对（DEC-32 要求）

libsignal 的依赖闭包同时含两个 getrandom 版本，**必须同时处理**：

- `getrandom 0.3.4`：经 `rand_core 0.9.5` ← `rand 0.9.5` ← `libsignal-core` / `libsignal-protocol` / `spqr v1.7.1`
- `getrandom 0.4.4`：经 `crypto-common 0.2.2` ← `aead 0.6.1` / `aes-gcm-siv 0.12.1` / `cipher 0.5.3` 等 RustCrypto 栈

Cargo 按版本统一 feature，因此两个版本都必须在 `Cargo.toml` 中显式声明 `wasm_js`。
两个版本的选择规则不同，但**都只需 `feature = "wasm_js"`，不需要设置任何 `getrandom_backend` cfg**：

- `getrandom 0.4.4`：`src/backends.rs:169-182` 在 `all(target_family = "wasm", any(target_os = "unknown", target_os = "none"))` 下只需 feature；
- `getrandom 0.3.4`：`src/backends.rs:188-202` 的 `all(target_arch = "wasm32", any(target_os = "unknown", target_os = "none"))` 分支同样只需 feature；
  其 `src/error.rs:153` 的 `WEB_CRYPTO` 描述需要 `getrandom_backend = "wasm_js"`，但 `src/backends/wasm_js.rs:69-72`
  在后端模块内自带该常量，故不依赖该 cfg。

两个版本的 `wasm_js` 后端均通过 `js_namespace = ["globalThis", "crypto"], js_name = getRandomValues, catch` 调用 Web Crypto，
`MAX_BUFFER_SIZE = 65536`。

实测依赖树（`cargo tree --offline -e features -i getrandom@<ver> --target <triple>`）：

| 目标 | getrandom 0.3.4 | getrandom 0.4.4 |
|---|---|---|
| `wasm32-unknown-unknown` | `feature "wasm_js"` 已启用 | `feature "wasm_js"` 已启用 |
| `x86_64-pc-windows-gnu`（宿主） | 无 `wasm_js`、无 `custom` | 无 `wasm_js`、无 `custom` |

**全依赖图无任何 crate 启用 `custom` feature。**

为满足 DEC-32「仅在对应 Web 构建目标启用相关 feature」，两个 getrandom 依赖声明在目标限定段：

```toml
[target.'cfg(all(target_arch = "wasm32", any(target_os = "unknown", target_os = "none")))'.dependencies]
getrandom_04 = { package = "getrandom", version = "=0.4.4", features = ["wasm_js"] }
getrandom_03 = { package = "getrandom", version = "=0.3.4", features = ["wasm_js"] }
```

## 关键实现约束

- **不得设置 `CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUSTFLAGS=--cfg getrandom_backend="custom"`**；本探针的正确构建前提是该变量为空。
- `wasm-bindgen-cli` 版本必须与 crate 侧 `wasm-bindgen` 精确一致（均为 `0.2.131`）。
- 未调用 `std::time::SystemTime::now()`（wasm32-unknown-unknown 上不可用）；probe 显式传入固定 `SystemTime`
  （`NOW_MILLIS = 1_700_000_000_000`）。libsignal 部分内部路径（如 `KyberPreKeyRecord::generate`）可能调用
  `SystemTime::now()`，相关路径本 probe 未触发、未验证。
- 探针内的最小 `block_on` 假定协议 future 首次 poll 即就绪（无 I/O），不需要异步运行时。

## 未验证 / 未完成

- 官方是否支持 wasm32：**否**（固定 rev 中无任何 wasm 适配代码）。
- **DEC-33（WASM 时间方案）未实现**：本探针仍传入固定 `SystemTime`，未引入 `web-time`，未区分单调时间 / 本地系统时间 /
  服务端权威时间 / 密码学有效期所需时间。
- 持久化 / 崩溃恢复、SessionRecord 序列化重载、多设备、SPQR 状态恢复、sealed sender（rayon）均未测试。
- **未测试 wasm 端与 native 端之间交换 libsignal 密文的互操作**（DEC-34 要求的跨平台互操作测试尚未建立）。
- 未评估生产体积（1.57 MB 未压缩）与性能。
- 许可证（libsignal `AGPL-3.0-only`）与生产安全验收**未通过**；DEC-34 批准的是平台适配维护成本，不代表许可证与生产验收。
- DEC-34 要求的最小差异 Fork、补丁差异清单、NOTICE、SBOM、自动化构建测试、安全更新评估机制均未建立。

## 独立复验（2026-12-31）

只读 verifier 独立复跑，**VERDICT: PASS**。要点：

- 提交范围恰为 9 个文件，工作树干净，无 `target/` / `pkg/` 被提交，敏感模式扫描 0 命中。
- 构建前提核实：`CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUSTFLAGS`、`RUSTFLAGS`、`CARGO_TARGET_*`、`CARGO_ENCODED_RUSTFLAGS` 均未设置；探针目录、父目录与用户目录均无生效 `.cargo/config.toml`；实际 `CARGO_HOME`（`C:\Users\youfak\.vfox\sdks\rust\cargo`）的 `config.toml` 仅含镜像与网络配置，**无 rustflags**。
- 在独立 target-dir 做**全量** wasm32 与宿主构建均 exit 0，新产物上 Node 正向 / 负面验证结果一致。
- 完整导入表仅两项：`__wbg_getRandomValues_5d8c030b527203a6` 与 `__wbindgen_init_externref_table`；导出表**无** `__getrandom_v03_custom`。
- `rand_core 0.9.5` 的 `unwrap_err()` 为出错即 panic 的 **fail-closed** 包装。
- 固定 rev 的 libsignal 检出中 `rust/**/*.rs` 与 `rust/**/*.toml` 对 `wasm-bindgen|wasm32|wasm_js` **0 命中**，支持「上游无 wasm 适配」表述。

复验指出的两项低严重度问题：

1. **已修复**：`run_browser.mjs` 原先只打印 `CHROME_EXIT`，Chrome 非零退出但已写出结果行时不会判失败；现已改为 `code !== 0` 即失败，修复后三项验证仍全部通过。
2. **保留（语义可接受）**：`verify_no_fallback.mjs` 断言 `calls > 0 && result !== 0`，未单独要求 `threw !== null`。返回非零步骤码同样属于「明确失败」，不构成弱随机源回退；本次实测以 `unreachable` trap 失败。

复验记录的观察与未能验证项：

- 不同 `--target-dir` 下 wasm 产物字节数相差 16 字节（默认 `1,567,686` vs 独立 target-dir `1,567,702`），运行时行为与随机调用计数完全一致；**未建立跨 target-dir 的逐字节可复现性**。
- 构建耗时（41.17s / 40.38s）与 `Locking 186 packages` 原始输出未逐字复现（为避免改写 `Cargo.lock` 未运行 `cargo generate-lockfile`）；`Cargo.lock` 条目数核对一致（187 条含根包）。
- **浏览器端负面路径（浏览器内让 Web Crypto 抛错）未单独测试**，负面控制仅在 Node 执行。
- 上游 wasm 适配缺失仅抽查 `rust/**/*.rs` 与 `rust/**/*.toml`，未审计其他语言绑定与全部文件类型。