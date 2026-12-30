# 候选密码学库许可证与可行性审查

> T1.3 验收项"候选库许可证审查完成"的取证记录。取证时间 2026-12-30。
> 全部结论来自 crates.io API 与上游仓库的 `Cargo.toml` / `LICENSE`，不是推测。
> 本文件**不**做选型决定 —— 选型属于 ADR 0002（T1.4）。

## 1. 取证结果

| 库 | crates.io 版本 | 许可证（crates.io `version.license`） | 最低 Rust | 上游仓库 |
|---|---|---|---|---|
| `openmls` | 0.10.0 | **MIT** | 1.94.0 | `openmls/openmls` |
| `openmls_traits` | 0.7.0 | **MIT** | 1.94.0 | `openmls/openmls`（`traits/`） |
| `mls-rs` | 0.58.2 | **Apache-2.0 OR MIT** | 1.82.0 | `awslabs/mls-rs` |
| `libsignal` | **不在 crates.io** | **AGPL-3.0-only**（官方 `LICENSE` + `rust/protocol/Cargo.toml` 的 `SPDX-License-Identifier: AGPL-3.0-only`） | 未取证 | `signalapp/libsignal` |

本机工具链为 `rustc 1.98.0`，满足上表全部 `rust-version` 要求。

## 2. MLS 候选

### 2.1 OpenMLS

- 许可证 **MIT**，与本项目已确认的开源发布形态（ADR 0011）无冲突。
- 上游 workspace 成员包含 **`openmls-wasm`** ⇒ 上游自身维护 WASM 构建目标。
- ⚠️ **但实测结论为负面**：`openmls 0.10.0` 无法直接构建为 `wasm32-unknown-unknown`（`getrandom 0.4` 必须显式选后端；`openmls` 自身 5 处 `unresolved import web_time`）。取证见 `probes/openmls-wasm/RESULT.md`。**上游存在 wasm 成员不等于可直接用于本项目的宿主模型。**
- 同一 workspace 提供 `openmls_rust_crypto` 与 `openmls_libcrux_crypto` 两套 CryptoProvider 实现，以及 `openmls_sqlite_storage`、`openmls_memory_storage` 存储后端。
- 另提供 `interop_client` 与 `compat_tests`，对跨实现互操作有直接投入。
- 未在本次取证中确认：是否有第三方密码学审计报告、审计覆盖的具体版本。

### 2.2 mls-rs

- 许可证 **Apache-2.0 OR MIT**（双许可），同样无冲突。
- 上游 workspace 成员包含 **`mls-rs-crypto-webcrypto`**（浏览器 WebCrypto 后端）与 `mls-rs-crypto-rustcrypto` / `openssl` / `awslc`（原生后端）⇒ 原生与 Web 两条路径都有对应 provider。
- 提供 `mls-rs-ffi` 与 `mls-rs-uniffi` ⇒ 已有成熟的跨语言绑定层，可与 Go cgo / 平台绑定对齐。
- 未在本次取证中确认：是否有第三方密码学审计报告。

## 3. Signal 候选（libsignal）

- **crates.io 上没有 `libsignal`**：查询 `https://crates.io/api/v1/crates/libsignal` 返回 404。
- crates.io 上的 `libsignal-protocol` **不是** Signal 官方产物：它是 2019 年由 `Michael-F-Bryan/libsignal-protocol-rs` 发布的 v0.1.0，与 `signalapp/libsignal` 无关，**不得误用**。
- 官方 workspace 位于 `signalapp/libsignal`，成员在 `rust/` 下（`rust/protocol`、`rust/crypto`、`rust/core`、`rust/zkgroup` 等 39 个 crate），只能通过 git 依赖或 vendoring 引入。
- 官方 workspace 使用 `resolver = "3"`，说明其构建假设较新的 Cargo 特性。
- **许可证已确认为 AGPL-3.0-only**（官方仓库 `LICENSE` 为 GNU AGPL v3，`rust/protocol/Cargo.toml` 首行标注 `SPDX-License-Identifier: AGPL-3.0-only`）。注意是 **only**，不是 "or later"。
- 与 ADR 0011 的关系：维护者已决定整个客户端栈开源发布并接受 AGPL-3.0 义务 ⇒ **AGPL-3.0-only 不构成阻断**；但"只允许 AGPL-3.0 这一版本"意味着未来不能改用更宽松的条款，灵活性低于 MIT/Apache 的 OpenMLS 与 mls-rs。
- 依赖链含 `libcrux-ml-kem`（`kyber` + `mlkem1024`）⇒ 具备后量子 KEM 能力。

## 4. 与本项目约束的对照

| 约束（AGENTS.md） | OpenMLS | mls-rs | libsignal |
|---|---|---|---|
| §8.2 不得自研密码学 | ✅ 使用成熟实现 | ✅ | ✅ |
| §8.1 群聊优先 MLS（RFC 9420） | ✅ | ✅ | ❌ Signal 协议，非 MLS |
| §6 许可证需审查 | ✅ MIT | ✅ Apache-2.0 OR MIT | ✅ AGPL-3.0-only（与 ADR 0011 相容） |
| §10 同一源码同时产出 native 与 wasm32 | ❌ **实测失败**（`probes/openmls-wasm/RESULT.md`） | ✅ **实测通过**（`probes/mls-rs-wasm/RESULT.md`），但随机源经 wasm-bindgen JS 胶水 | ❌ **实测失败**（`probes/libsignal/RESULT.md`） |
| §53 需要稳定的 C ABI / FFI | ⚠️ 需自行封装 | ✅ 已有 `mls-rs-ffi` / `uniffi` | ⚠️ 需自行封装 |
| 依赖可从 crates.io 锁定版本 | ✅ | ✅ | ❌ 只能 git / vendor |

## 5. 本次取证**未**确认的事项

以下各项在 T1.4 决策前必须补齐，不能凭推测填写：

1. 三个候选是否具备**第三方密码学审计报告**，以及审计覆盖的具体版本与范围。
3. ~~各候选在 `wasm32-unknown-unknown` 上的实际编译结果~~ ⇒ **三者均已实测**：`openmls` ❌、`libsignal` ❌、`mls-rs` ✅。三者的随机源都经由 JS 胶水（getrandom `wasm_js` 后端或 WebCrypto），与本仓库的宿主导入设计冲突。
4. 各候选在目标平台（Android JNI / iOS Swift / 桌面 C ABI）上的最小可用产物与体积。
5. MLS 群规模（§42 阶梯 50 → 50,000）与设备数下的实测性能。

## 6. 结论（仅限许可证与可获得性）

- **OpenMLS 与 mls-rs 在许可证与可获得性上均满足要求**；但 **wasm32 可行性不能凭上游存在 wasm 成员就判定** —— `openmls` 已实测失败，结论必须以实测为准。
- **群聊库尚未锁定**：维护者 2026-12-30 的正式批准要求"优先评估 OpenMLS 和 mls-rs"，本文件不构成选型结论。
- **审计与 wasm32 的张力**（详见 `docs/security/candidate-audit-evidence.md`）：`openmls` 有 SRLabs 审计但**无法构建 wasm32**；`mls-rs` **能构建 wasm32** 但未找到第三方审计。该冲突需维护者决策，不得由实现方自行取舍。
- **libsignal 无法从 crates.io 锁定版本**，只能 git 依赖或 vendoring，这与 §6"固定依赖来源、版本、校验信息"的要求冲突，必须在 ADR 0002 中显式处理。
- 本文件不构成选型结论；选型需要 §5 的未确认项补齐后由维护者签署。
