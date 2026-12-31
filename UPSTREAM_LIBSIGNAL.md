# libsignal 上游登记（DEC-34 在本仓库内可完成的部分）

> 适用范围：`e2ee-crypto-core` 根 crate 的 Signal 1:1 会话核心（`src/signal.rs`、`tests/signal.rs`）。
> 本文件只登记事实与门禁，**不代表许可证合规、独立复验或生产安全验收已经完成**。

## 1. 上游与固定版本

| 项 | 值 |
|---|---|
| 上游 URL | `https://github.com/signalapp/libsignal` |
| 固定方式 | `Cargo.toml` 以完整 git `rev` 固定（非分支、非 tag、非 crates.io） |
| 固定 `rev` | `8e12b1526f34313ca1d5a59dcea355e47caecde8`（探针实测记录：2026-12-18，"Implement PQ device provisioning"；workspace 版本 `0.110.0`，crate 版本 `0.1.0`） |
| 直接依赖 crate | `libsignal-protocol` |
| 随该 `rev` 引入的 workspace crate | `libsignal-core`、`libsignal-debug`、`signal-crypto` |
| 外部 git 传递依赖 | `spqr`（Sparse Post-Quantum Ratchet），由上游 workspace 固定为 tag `v1.7.1` → commit `9b848ebbdc8d27571859806d2d55a56206d95dd3`（`Cargo.lock` 中记录） |
| 许可证 | 上述 4 个 libsignal crate 与 `spqr` 均为 `AGPL-3.0-only`（取自 crate 元数据）；整条闭包还包含 `hpke-rs`、`hpke-rs-crypto`（`MPL-2.0`）。完整清单见 `NOTICE` |
| 目标平台 | 本切片只在 Native（`x86_64-pc-windows-gnu`）构建；依赖在 `Cargo.toml` 中按 `cfg(not(target_arch = "wasm32"))` 限定，`src/signal.rs` 同样门控。**wasm 未构建、未验证** |

`Cargo.lock` 中核对到的固定来源：

```text
source = "git+https://github.com/signalapp/libsignal?rev=8e12b1526f34313ca1d5a59dcea355e47caecde8#8e12b1526f34313ca1d5a59dcea355e47caecde8"
source = "git+https://github.com/signalapp/SparsePostQuantumRatchet.git?tag=v1.7.1#9b848ebbdc8d27571859806d2d55a56206d95dd3"
```

`Cargo.lock` 已随本次变更提交；构建必须使用 `cargo build --locked` / `cargo test --locked`，否则视为未通过锁定校验。

## 2. 实际使用的协议变体与 API 依据

- **初始密钥协商：PQXDH（Kyber1024）**。依据：
  - `libsignal-protocol` 的 `session.rs::build_prekey_session_inner` 对非 PQ 版本直接返回错误 `"X3DH no longer supported"`，旧 X3DH 已被上游拒绝；
  - `PreKeyBundle::new` 要求 Kyber pre-key 及其签名；`src/signal.rs` 生成 `kem::KeyPair::generate(kem::KeyType::Kyber1024, ...)` 并签名导出；
  - 首条出站消息由 `message_encrypt` 产出 `CiphertextMessage::PreKeySignalMessage`（libsignal 的 PreKey 消息）。
- **Ratchet：libsignal 的 Triple Ratchet（SPQR）**。依据：`session_management.rs` 的公开入口 `message_encrypt` / `message_decrypt` 将所有 ratchet 运算委托给 `TripleRatchet` / `OutgoingTripleRatchet`（`session_management.rs:19-21`），依赖闭包内含 `spqr v1.7.1`；本 crate 不选择、不配置、不实现 Ratchet。
- **调用的上游 API 表面**（仅公开 API，无 `unsafe`、无算法自实现）：
  - 身份：`IdentityKeyPair::generate` / `serialize` / `try_from`、`IdentityKey::decode`、`PrivateKey::calculate_signature`、`KeyPair::generate`；
  - PreKey：`PreKeyRecord::new`、`SignedPreKeyRecord::new`、`KyberPreKeyRecord::new`、`kem::KeyPair::generate`、`Timestamp::try_from`、`PreKeyBundle::new`、`PublicKey::deserialize`、`kem::PublicKey::deserialize`；
  - 存储：`InMemSignalProtocolStore::new` 及 `IdentityKeyStore` / `PreKeyStore` / `SignedPreKeyStore` / `KyberPreKeyStore` trait 方法；
  - 会话与消息：`initiate_session`、`message_encrypt`、`message_decrypt`、`PreKeySignalMessage::try_from`、`SignalMessage::try_from`、`CiphertextMessage::serialize`。
- **随机源**：`src/signal.rs` 内的 `ProtocolCsprng` 适配器把 `crate::rng::fill`（Native 为 OS CSPRNG）接到 libsignal 要求的 `rand` 0.9 `Rng + CryptoRng` 参数；无弱随机回退。`rand` 0.9.5 原本就在 libsignal 的传递闭包中。
- **PreKey 外层版本字节的已知行为**：`kind = 1` 的 PreKey 密文首字节当前为 `0x44`。上游解析器（`protocol.rs:446`）只校验高 4 位（必须为 3 或 4）而忽略低 4 位，且外层 PreKey 包装本身没有 MAC。因此翻转低 4 位任一比特仍会被接受并返回发送者原明文（无伪造、无降级，但该字节未被认证）；翻转高 4 位会被拒绝。本 crate **不**增加严格的低 4 位拒绝：该常量属于 libsignal，硬编码会使未来上游修订可能拒绝合法消息，而该字节不承载认证或密钥派生语义，拒绝它没有安全收益。`tests/signal_ffi.rs` 固定了当前行为，升级 `rev` 时行为变化会被测试发现。
- **失败行为**：所有解密/协议失败返回 `SignalError`（静态文案，不回显密钥/明文/密文），不返回明文、不自动降级、不切换到其他协议。

## 3. 补丁差异清单

- **无差异，未使用 Fork。**
- 未修改上游源码，未打本地补丁，未 vendoring，未引入 crates.io 上的同名非官方 crate（crates.io 的 `libsignal-protocol` v0.1.0 不是官方产物，禁止使用）。
- `spqr` 的 `v1.7.1` 由上游 workspace 的 `Cargo.toml` 固定，不是本仓库的选择；其 commit 由 `Cargo.lock` 锁定。
- 本仓库只新增 `src/signal.rs` 适配层与 `tests/signal.rs`，不含对上游行为的修改。

## 4. 升级回归门禁（G9 / KI-73）

实测结论见 `probes/libsignal/API_STABILITY.md`：libsignal Rust API **无 semver 稳定保证**，2026 年内至少两轮破坏性变更影响本项目依赖面，且 `spqr` 随 `rev` 联动变化。因此升级 `rev` 不是只改版本字符串，必须：

1. **重跑探针运行门禁**（KI-73）：
   ```powershell
   cargo run --manifest-path probes/libsignal/Cargo.toml --release --example native_call
   ```
   期望退出码 0 且输出 `NATIVE_CALL_OK`（覆盖 PQXDH 建链与双向加解密）。
2. **重跑根 crate 的全部门禁**：
   ```powershell
   Set-Location e2ee-crypto-core
   $env:CARGO_TERM_COLOR='never'
   cargo build --locked
   cargo test --locked
   cargo clippy --locked -- -D warnings
   ```
   其中 `tests/signal.rs` 断言初始消息类型为 `PreKey`、后续为 `Whisper`，并覆盖重复建链、错误 bundle、篡改密文。
3. **核对 `Cargo.lock`**：确认 4 处 `libsignal` 记录为同一精确 `rev`，确认 `spqr` 版本与 commit，然后重新生成/核对 `NOTICE` 的依赖清单；任何 `rev` 变更必须同时复核许可证清单。
4. **复核语义变化**，不仅编译通过：逐条阅读上游 `rust/protocol/src` 的变更（例如安全相关校验、错误类型、会话管理策略），记录评估结论。

## 5. 安全更新评估入口

- **当前没有自动化安全更新评估机制**（DEC-34 该项未完成）。
- 人工入口：关注 `https://github.com/signalapp/libsignal` 中触及 `rust/protocol/src` 的提交与 `spqr` 的 tag 变化；候选 `rev` 必须先通过第 4 节门禁，再决定是否升级；禁止绕过门禁直接改 `rev`。
- 未建立：SBOM、自动化依赖漏洞扫描告警、跨平台（Android/iOS/桌面）互操作测试、安全更新评估流程文档化与责任人。

## 6. 安全与审计状态（如实标注）

- 依据 `probes/libsignal/INVESTIGATION.md` 第 9 节：**未找到针对该 `rev`（workspace 0.110.0 / spqr 1.7.1）的第三方密码学审计报告**；检索仅通过公开 `web_search`，未穷尽官方渠道，“未找到”不等于“不存在”。
- 因此任何代码注释、文档或提交消息**不得**声称本依赖“已通过审计”“已通过生产安全验收”。本文件同样不作此声明。
- 许可证合规（AGPL-3.0-only、MPL-2.0）尚未完成评估，见 `NOTICE`。

## 7. 本切片未覆盖

- wasm 构建与浏览器互操作（DEC-32 随机源后端未在本切片处理；不得声称 wasm 可用）；
- C ABI / FFI 导出（ABI 版本 1 与既有导出保持不变）；
- 持久化、会话重载、崩溃恢复、多设备（Sesame 或等效机制）、乱序/长期离线恢复、设备撤销与密钥透明度；
- SBOM、跨平台互操作测试、自动化安全更新评估机制、独立复验。
