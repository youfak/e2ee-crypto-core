# libsignal (pinned rev) on wasm32 — probe result

> 实测时间：2026-12-31
> 工具链：\`rustc 1.98.0 (88d9e12ae 2026-08-18)\`、\`cargo 1.98.0 (797e8a9bc 2026-08-05)\`，
> target \`wasm32-unknown-unknown\`。浏览器：Chrome 159.0.8154.113（headless=new）。
> 固定依赖：\`libsignal-protocol = { git = "https://github.com/signalapp/libsignal", rev = "8e12b1526f34313ca1d5a59dcea355e47caecde8" }\`，
> \`spqr\` 由 libsignal 固定为 tag \`v1.7.1\` → commit \`9b848ebbdc8d27571859806d2d55a56206d95dd3\`。
> 随机源：getrandom \`custom\` 后端（同时覆盖依赖图中的 0.3.4 与 0.4.4）→ 宿主 import
> \`e2ee_host.e2ee_host_random_fill\` → 宿主 \`crypto.getRandomValues\`。

## 结论

**固定 commit 的官方 libsignal 可以在 wasm32-unknown-unknown 上构建，并且真实执行
PQXDH 建链 + 双向消息加解密。** 此前 probe 记录的 wasm32 失败根因是“未给 getrandom 0.3/0.4
选择后端”，不是 libsignal 本身无法编译到 wasm。**但上游官方并不支持 wasm32**：在固定 rev 的仓库中
检索不到任何 wasm32 / wasm-bindgen 适配代码；该能力依赖本项目维护的 getrandom 后端配置与宿主导入，
属于项目自担风险的可行性结论，不是上游承诺。

## 构建命令与输出

\`\`\`powershell
cd e2ee-crypto-core/probes/libsignal-wasm
$env:CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUSTFLAGS='--cfg getrandom_backend="custom"'
cargo build --release --locked --offline --target wasm32-unknown-unknown
\`\`\`

\`\`\`text
Compiling libsignal-wasm-probe v0.0.0 (...\probes\libsignal-wasm)
Finished \`release\` profile [optimized] target(s) in 1.92s
LIBSIGNAL_WASM_BUILD_EXIT=0
\`\`\`

首轮完整依赖编译耗时 1m02s。产物 \`libsignal_wasm_probe.wasm\` = 1,604,125 字节；
import table 只有 1 项：

\`\`\`text
import kind=0  e2ee_host :: e2ee_host_random_fill
has_wbindgen_imports: False
has_js_random_imports: False
\`\`\`

无需 wasm-bindgen 胶水；导出 memory、\`__getrandom_v03_custom\` 与
\`probe_libsignal_roundtrip\`。\`probe_libsignal_roundtrip\` 在 wasm 内生成 identity /
pre-key / Kyber1024 key，建立 PQXDH 会话，Alice→Bob 与 Bob→Alice 加解密并校验明文，成功返回 0。

## 运行时实测

Node v26.4.0（\`node verify_node.mjs\`）：

\`\`\`json
{"result":0,"rngCalls":107,"rngBytes":832,"ok":true,"status":"LIBSIGNAL_WASM_OK"}
\`\`\`

真实 Chrome 159 headless（\`node run_browser.mjs\`）：

\`\`\`text
CHROME_EXIT=0
BROWSER_RESULT: {"result":0,"rngCalls":107,"rngBytes":832,"ok":true,"status":"LIBSIGNAL_WASM_OK"}
\`\`\`

107 次随机请求（共 832 字节）全部由宿主 \`crypto.getRandomValues\` 提供。

## 关键实现约束

- libsignal 的依赖闭包同时含 \`getrandom 0.3.4\`（rand 0.9 / libsignal / spqr）与
  \`getrandom 0.4.4\`（RustCrypto crypto-common 等）。目标级
  \`--cfg getrandom_backend="custom"\` 对两者同时生效（两者 backends.rs 都先匹配 custom），
  二者调用同一个官方 hook 符号 \`__getrandom_v03_custom\`。
- 两个版本的 \`Error\` 均为 \`pub struct Error(NonZeroRawOsError)\`，本 probe 以
  getrandom 0.4 的 \`Error\` 作为 shim 返回类型，Node/Chrome 运行成功；但上游未承诺跨版本
  共享 hook 的 ABI 兼容性，生产前需锁定版本并做回归（或用单一版本 getrandom，若上游允许）。
- 必须使用 target 级 rustflags；不能全局 RUSTFLAGS（会影响 host proc-macro）。
- 未调用 \`std::time::SystemTime::now()\`（wasm32-unknown-unknown 上不可用）；probe 显式传入
  固定 \`SystemTime\`。libsignal 部分内部路径（如 \`KyberPreKeyRecord::generate\`）可能调用
  \`SystemTime::now()\`，相关路径本 probe 未触发、未验证。

## 未验证

- 官方是否接受/支持 wasm32：否（未见任何 wasm 适配；上游仅支持 native 绑定）。
- 持久化/崩溃恢复、SessionRecord 序列化重载、多设备、SPQR 状态恢复、sealed sender（rayon）。
- ~~未测试 \`wasm_js\` 后端在 libsignal 上的构建/运行~~ —— **已于 2026-12-31 完成**，见 \`../libsignal-wasm-js/RESULT.md\`（DEC-32 指定的 Web 生产随机源路径；本 \`custom\` 探针仅作可行性证据，**不得作为生产路径**）。
- 未测试 wasm 端与 native 端之间交换 libsignal 密文的互操作。
- 未评估生产体积（1.60 MB 未压缩）与性能。
