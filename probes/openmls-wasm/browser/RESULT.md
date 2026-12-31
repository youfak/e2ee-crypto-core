# OpenMLS 0.10.0 real MLS round-trip on wasm32 — probe result

> 实测时间：2026-12-31（环境 GMT+8）
> 工具链：\`rustc 1.98.0 (88d9e12ae 2026-08-18)\`、\`cargo 1.98.0 (797e8a9bc 2026-08-05)\`、
> host \`x86_64-pc-windows-gnu\`，target \`wasm32-unknown-unknown\`。
> \`wasm-bindgen-cli 0.2.131\`（精确版本，与 Cargo.lock 中的 wasm-bindgen 0.2.131 匹配）。
> 浏览器：Chrome 159.0.8154.113（headless=new，真实 Chromium 引擎）。
> 随机源：openmls/js -> getrandom 0.4.4 wasm_js -> globalThis.crypto.getRandomValues。

## 结论

**OpenMLS 0.10.0 可以在 wasm32-unknown-unknown 上构建、加载并执行真实 MLS 建组 / 加成员 /
双向加解密 / 导出密钥。** 这一 probe 不再只是编译检查：Node v26.4.0 与真实无头 Chrome 都返回
\`OPENMLS_WASM_OK\`。

## 依赖锁定（全部由 Cargo.lock 固定）

| crate | version | checksum |
|---|---|---|
| openmls | 0.10.0 | \`36162dca903ac9162dd359d6683b343373028bdc16a2fff2701ab4b614b207b7\` |
| openmls_rust_crypto | 0.7.0 | \`2de8d769a3eaf9f67dc3dd06f087a39ec2de6ec942894e20a1d3dcbbcd8b3e3c\` |
| openmls_basic_credential | 0.7.0 | \`be447e7659659971f879830a3f1eb6b3537b308f658dc2d27b54e76961373041\` |
| openmls_traits | 0.7.0 | \`dde5fa55156feb1164629d3026842e09904dd23d59015d0656788611893a3206\` |
| openmls_memory_storage | 0.7.0 | \`ee9949127e387f0d9e890421606a55086aac1c78adbd3d4eaec7fa5127f296cc\` |
| getrandom | 0.4.4 | \`5f75376cdd048a779756122d303fbc591883b726d51683b0d6f681990d188f3f\` |
| wasm-bindgen | 0.2.131 | \`18e5f814917065b8ddd19846d13f505774b4a5467eecb0bbe8d4b09212855868\` |
| js-sys | 0.3.108 | \`33915f1f0a132c7128a9498205a2a52446ad796544e3e3b95dda059c48b7a849\` |
| web-time | 1.1.0 | \`5a6580f308b1fad9207618087a65c04e7a10bc77e02c8e84e9b00dd4b12fa0bb\` |
| tls_codec | 0.5.0 | \`18cc98286004cea38f717e2b03d990fc774fbfd38a82720de40e5c94365067c8\` |
| rayon | 1.12.0 | \`fb39b166781f92d482534ef4b4b1b2568f42613b53e5b6c160e24cfbfa30926d\` |

上游来源：crates.io 元数据确认 \`openmls\` newest/max_stable = 0.10.0，checksum 同上；
GitHub tag \`openmls-v0.10.0\` = commit \`b6ba93c45caede1161d2397e1d346b819ba53d1c\`。

## 构建与运行命令

\`\`\`powershell
cd e2ee-crypto-core/probes/openmls-wasm/browser
cargo build --release --locked --offline --target wasm32-unknown-unknown
wasm-bindgen --target web --out-dir pkg --out-name openmls_browser_probe \`
  target/wasm32-unknown-unknown/release/openmls_browser_probe.wasm
node verify_node.mjs pkg/openmls_browser_probe.js
node run_browser.mjs
\`\`\`

## 实测输出

\`cargo build --release --locked --offline --target wasm32-unknown-unknown\`：

\`\`\`text
Finished \`release\` profile [optimized] target(s) in 0.35s
OPENMLS_LOCKED_OFFLINE_EXIT=0
\`\`\`

原始 wasm：3,463,096 字节；经 wasm-bindgen 0.2.131 处理后 \`openmls_browser_probe_bg.wasm\`
2,864,987 字节。原始模块 import table（10 个导入）：

\`\`\`text
__wbindgen_placeholder__ :: __wbg_getRandomValues_2dd18d196cda08aa
__wbindgen_placeholder__ :: __wbg_now_6ee7c0d30965adb1
__wbindgen_placeholder__ :: __wbindgen_describe
__wbindgen_placeholder__ :: __wbindgen_object_drop_ref
__wbindgen_placeholder__ :: __wbg_Error_562e9416b3d784fb
__wbindgen_placeholder__ :: __wbg___wbindgen_throw_a69a1cfc42edeaa0
__wbindgen_placeholder__ :: __wbg___wbindgen_jspi_spawn_poll_b93e9cecfa386611
__wbindgen_externref_xform__ :: __wbindgen_externref_statics_end
__wbindgen_externref_xform__ :: __wbindgen_externref_table_set_null
__wbindgen_externref_xform__ :: __wbindgen_externref_table_grow
\`\`\`

Node v26.4.0：

\`\`\`text
NODE_RESULT: OPENMLS_WASM_OK welcome_bytes=383 ciphertext_bytes=175 reply_ciphertext_bytes=175 export_hex=5eb141929202d4615017b0f06c82080d2d276c3d9f3996b2243bcf2ca8ecff13
NODE_EXIT=0
\`\`\`

真实 Chrome 159 headless：

\`\`\`text
SERVING http://127.0.0.1:11015/index.html
CHROME_EXIT=0
BROWSER_RESULT: OPENMLS_WASM_OK welcome_bytes=383 ciphertext_bytes=175 reply_ciphertext_bytes=175 export_hex=6bf5624ac40b5ab2318ffa009b05a28f8e4130f4b1507cde02c8ecbe5be3e90c
RUNNER_EXIT=0
\`\`\`

`export_hex` 每次运行不同是预期行为（随机密钥/随机加密）；两次都验证了 Alice/Bob 导出一致、
双向明文一致、密文不包含明文。

## 官方 openmls-wasm 示例（tag openmls-v0.10.0）核验

官方仓库内有 \`openmls-wasm/\`（\`publish = false\`，README 自称 experimental bindings）与文档
\`book/src/user_manual/wasm.md\`。build.sh 使用 \`wasm-pack build --target web\`，
并在 Cargo.toml 中启用 \`openmls = { features = ["js"] }\`。

在 \`%TEMP%\` 浅克隆 tag \`openmls-v0.10.0\`（commit b6ba93c4...）后实测：

\`\`\`text
cargo build -p openmls-wasm --release --target wasm32-unknown-unknown
Finished \`release\` profile [optimized] target(s) in 3m 03s
OFFICIAL_WASM_BUILD_EXIT=0
openmls_wasm.wasm = 3,386,638 bytes
\`\`\`

官方仓库 \`Cargo.lock\` 将 \`wasm-bindgen\` 锁在 0.2.129，而本机 CLI 为 0.2.131；对官方产物执行
\`wasm-bindgen --target nodejs\` 报 schema mismatch（rust 0.2.129 vs binary 0.2.131），属预期版本
门禁，不是项目缺陷。运行官方示例需要匹配的 CLI/wasm-pack 版本；本项目 probe 已固定 0.2.131 并在
Node/Chrome 中完成等价运行验证。

## 这一 probe 证明了什么、没证明什么

证明：
- openmls 0.10.0 在 wasm32-unknown-unknown 上真实构建、实例化、执行 MLS 协议流程；
- 随机源走 getrandom 0.4.4 \`wasm_js\` 后端，其实现调用 \`globalThis.crypto.getRandomValues\`
  （见 registry \`getrandom-0.4.4/src/backends/wasm_js.rs\`），不是 \`Math.random\` 或自研 PRNG；
- 浏览器端需要 wasm-bindgen 生成的 JS 胶水（RNG 与 web-time 时钟均如此），且 wasm-bindgen
  CLI 0.2.131 与 crate 0.2.131 精确匹配时可用。

没证明：
- 未实现持久化/重载、多设备、成员移除、跨 Epoch、并发 Commit、乱序等场景；
- 未做 openmls native ↔ wasm32 的密文/状态互操作（当前只分别运行）；
- 未测试自定义随机源（custom backend）在此浏览器 probe 中的运行（见
  \`../with-js-custom-rng\` 的编译与 import 结果；它可构建，但 web-time 仍需 wasm-bindgen 时钟胶水）；
- 未评估生产体积/性能；release 产物仍约 2.86 MB。
