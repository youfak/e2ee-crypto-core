# mls-rs wasm32 可行性探针 —— 实测结果

> ADR 0002 §9.1 门禁 2 的取证（三个候选中最后一个）。
> 实测时间 2026-12-30。工具链：`rustc 1.98.0`，target `wasm32-unknown-unknown`。

## 结论

**`mls-rs 0.58.2` + `mls-rs-crypto-webcrypto 0.16.0` 能构建为 `wasm32-unknown-unknown` 模块。**

这是三个候选中**唯一**能在 wasm32 上构建的：

| 候选 | wasm32 构建 | 随机源路径 |
|---|---|---|
| `openmls 0.10.0` | ❌ 失败 | `getrandom 0.4` 需显式后端；自身 5 处 `web_time` 未解析 |
| `libsignal`（rev `8e12b152`） | ❌ 失败 | `getrandom 0.3`（需配置标志）+ `getrandom 0.4`（需 feature） |
| **`mls-rs 0.58.2`** | ✅ **通过** | `mls-rs-crypto-webcrypto` → wasm-bindgen / WebCrypto |

## 依赖组合（实测）

```toml
mls-rs = { version = "0.58", default-features = false, features = ["std"] }
mls-rs-crypto-webcrypto = "0.16"
```

两点必须注意：

1. **`default-features = false` 是必需的**：默认 feature 集合包含 `rayon`，它不以 wasm32 为目标。
2. **`mls-rs` 本身不含任何加密 provider**，provider 必须由应用自备。WebCrypto provider 是浏览器宿主场景下相关的那一个。

编译输出确认的关键版本：

```
mls-rs v0.58.2
mls-rs-core v0.27.0
mls-rs-crypto-traits v0.22.1
mls-rs-crypto-hpke v0.22.1
mls-rs-crypto-webcrypto v0.16.0
```

⚠️ **各 crate 版本号相互独立**（`mls-rs` 0.58 vs `mls-rs-crypto-webcrypto` 0.16）。锁定依赖时必须逐个固定，不能假设同一版本号。

## 关键架构影响：随机源仍然走 JS 胶水

编译输出包含：

```
wasm-bindgen-macro v0.2.131
js-sys v0.3.108
web-sys v0.3.108
serde-wasm-bindgen v0.6.5
wasm-bindgen-futures v0.4.81
```

⇒ WebCrypto provider 通过 **wasm-bindgen 的 JS 胶水**工作，产出的 wasm 模块会导入 `__wbindgen_*` / `__wbg_*` 函数，**必须由宿主提供**。

这与本仓库 `e2ee-crypto-core` 已采用的"宿主导入 `e2ee_host.e2ee_host_random_fill`"设计冲突。

**三者的差别是"能不能构建"，不是"随机源是否走 JS 胶水"** —— 后者三者一致：

- openmls / libsignal：`getrandom` 的 `wasm_js` 后端 → wasm-bindgen
- mls-rs：`mls-rs-crypto-webcrypto` → wasm-bindgen + WebCrypto

因此 T1.8 必须在两条路径中做出选择（ADR 0002 §10）：

1. 为各栈注册 `getrandom` custom backend，把随机源统一路由到宿主导入 —— 单一随机源、无 JS 胶水依赖；
2. 接受 wasm-bindgen 胶水，由 Go WASM 宿主提供 `__wbindgen_*` / `__wbg_*` 导入。

**禁止同时存在两套随机源。**

## 本探针的局限

- 产物 `mls_rs_wasm_probe.wasm` 只有 **325 字节**：探针的 `src/lib.rs` 只导出一个常量标记，未引用 `mls-rs` 的任何类型，链接器把依赖全部 GC 掉了。因此**本探针只证明"能构建"，没有验证产物实际导入了哪些 wasm 函数**。
- 未验证：`mls-rs` 在 wasm32 上的运行时行为、内存占用、产物体积（真实使用时）。
- 未验证：`mls-rs-crypto-rustcrypto` 等其他 provider 在 wasm32 上的构建。
- 未验证：与既有 MLS 实现的互操作。

## 复现方式

```bash
cargo build --manifest-path e2ee-crypto-core/probes/mls-rs-wasm/Cargo.toml \
  --release --target wasm32-unknown-unknown
```

## 环境备注

本次构建期间 `rsproxy.cn` 出现瞬时 DNS 失败（`Could not resolve host`），重试后恢复。
`index.crates.io` 与 `static.crates.io` 在本机 **DNS 完全不可达**，因此该镜像是本机唯一的
crates 源。这是环境约束，不是项目问题，但会影响 CI 的可复现性：CI 必须显式固定 registry。
