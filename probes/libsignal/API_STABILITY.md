# libsignal Rust API 稳定性实测（ADR 0002 §9.2 门禁 G9）

> 实测时间 2026-12-30。方法：对 `probes/libsignal` 的 `examples/native_call.rs`（**覆盖本项目实际依赖的 API 表面**）在多个历史 `rev` 上做 `cargo check` / `cargo run`，记录兼容性与运行结果。
> 全部结论来自实测；**抽样范围与未验证项见第 6 节**。

## 1. 我们依赖的 API 表面

`examples/native_call.rs` 用到的 libsignal 符号（这就是未来 `SignalProvider` 的最小依赖面）：

- 身份与密钥：`IdentityKeyPair::generate`、`identity_key()`、`private_key().calculate_signature`、`KeyPair::generate`、`kem::KeyPair::generate` + `kem::KeyType::Kyber1024`、`serialize()`
- 记录与包：`PreKeyRecord::new`、`SignedPreKeyRecord::new`、`KyberPreKeyRecord::new`、`PreKeyBundle::new`、`Timestamp::from_epoch_millis`
- 地址与存储：`ProtocolAddress::new`、`DeviceId::new`、`InMemSignalProtocolStore::new`、`save_pre_key` / `save_signed_pre_key` / `save_kyber_pre_key` / `get_identity_key_pair`
- 会话与消息：`initiate_session`、`message_encrypt`、`message_decrypt`、`CiphertextMessage::serialize` / `message_type`

## 2. 变更频率（实测）

| 项 | 数值 |
|---|---|
| 仓库提交总数（HEAD） | 4,597 |
| 最近 12 个月提交（2026-01-01 ~ 2026-12-30） | 834 |
| 其中触及 `rust/protocol/src` 的提交 | **35**（约 3 次/月，约占 4%） |
| 本次抽样 `rev` 数 | 9 |

2026 年触及 `rust/protocol/src` 的提交中，与会话/消息 API 直接相关的代表项（完整列表可用第 7 节命令复现）：
`1:1 decryption takes local address`(03-27)、`MAC sender ID`(04-01)、`Force SPQR v1`(04-03)、`Refactor 1:1 messaging code`(04-13)、`SPQR: API changes …`(05-08)、`Update spqr, curve25519-dalek, RustCrypto crates, and libcrux-ml-kem`(07-20)、`Remove require_pq_ratio`(08-06)、`Tahini session management protocol`(10-22)、`Store last received identity`(11-11)、`Reject prekey message to own base key`(11-12)、`Validate KEM public keys before encapsulating`(11-24)、`Simplify log lines`(12-02)。

## 3. 逐 `rev` 结果

固定工具链 `1.98.0-x86_64-pc-windows-gnu`，`cargo check --example native_call`；通过后再 `cargo run --release --example native_call`。

| `rev` | 日期 | 提交 | check | 运行 | SPQR |
|---|---|---|---|---|---|
| `73071eee` | 2026-01-12 | Use *_chunk helpers… | ❌ **20 个错误**（`E0425` `initiate_session` 不存在；`E0061` 参数个数 6→7 / 8→9；`E0277` store trait 约束不满足） | — | 未记录 |
| `aeff9772` | 2026-06-08 | Be more specific with errors… | ❌ 1 个错误（`E0425` `initiate_session` 不存在） | — | 未记录 |
| `2a569601` | 2026-09-14 | Expose AuthKeysService.setOneTimeEcPreKeys | ❌ 1 个错误（`E0425`） | — | 未记录 |
| `2bb48724` | 2026-10-08 | Expose AuthAccountsService.getAccountEntitlements | ❌ 1 个错误（`E0425`） | — | 1.6.0 |
| **`cf148c45`** | **2026-10-22** | **Tahini session management protocol** | ✅ 0 错误 | ✅ `NATIVE_CALL_OK` | 1.6.0 |
| `a1e65d04` | 2026-11-12 | Reject prekey message to own base key | ✅ 0 错误 | ✅ `NATIVE_CALL_OK` | 1.6.0 |
| `8dc62b02` | 2026-11-24 | protocol: Validate KEM public keys before encapsulating | ✅ 0 错误 | ✅ `NATIVE_CALL_OK` | 1.7.0 |
| `d6127470` | 2026-12-02 | protocol: Simplify log lines | ✅ 0 错误 | ✅ `NATIVE_CALL_OK` | 1.7.0 |
| `8e12b152`（**当前固定**） | 2026-12-18 | Implement PQ device provisioning | ✅ 0 错误 | ✅ `NATIVE_CALL_OK` | 1.7.1 |

## 4. 破坏性变更定位

- 夹逼：`2bb48724`（2026-10-08）失败，`cf148c45`（2026-10-22）通过 —— 二者是**相邻的协议提交**，因此 `initiate_session` 形态的会话 API 是在 `cf148c45` 引入的。
- pickaxe 佐证：`git log -S'initiate_session' -- rust/protocol/src` 与 `git log -S'process_prekey_bundle' -- rust/protocol/src` 的**首个命中均为 `cf148c45`（2026-10-22，"Tahini session management protocol"）**。
  ⚠️ pickaxe 继续向后遍历时因 promisor 远程 TLS 握手失败而中断，**未能穷举全部命中**；结论以相邻 `rev` 的编译夹逼为准。
- 2026-01 的 `rev` 显示**更早还有一轮破坏性变更**：store 组合方式与函数参数个数都不同（`E0061`、`E0277`），不仅是 `initiate_session` 改名。

## 5. 结论与升级策略（技术结论）

1. **API 不稳定**：2026 年内至少两轮破坏性变更影响我们依赖的表面；当前写法在 `cf148c45`（2026-10-22）之前的**全部 4 个抽样 `rev` 上都无法编译**。
2. **最近窗口稳定**：`cf148c45` → 当前固定 `rev`（约 8 周、5 次协议提交）内，4 个抽样 `rev` 全部编译通过且运行 `NATIVE_CALL_OK`（PQXDH 建链 + 双向加解密，密文类型 `PreKey` / `Whisper`、长度 1775 / 72 B 与固定 `rev` 一致）。
3. **依赖连带变动**：SPQR 随 `rev` 变化（1.6.0 → 1.7.0 → 1.7.1），升级 `rev` 必须同时更新并重新校验 `Cargo.lock`。
4. **升级成本**：不是"改一行版本号"。必须重跑 `examples/native_call.rs`（可作为升级回归门禁）并复核锁文件；跨越大版本窗口时需要改代码。
5. **锁定要求**：必须固定 `rev` + 提交 `Cargo.lock`；任何 `rev` 变更都要走回归，不得只更新版本字符串。

## 6. 未验证 / 抽样局限

- 抽样 9 个 `rev`，**不是**对 2026 年 35 次协议提交或全部 4,597 次提交的穷举；`ff71b2a0`（2026-10-27）与 `e96e08b2`（2026-11-11）未单独测试（其前后 `rev` 均通过）。
- 只评估 `libsignal-protocol`（及间接的 `libsignal-core` / `signal-crypto` / SPQR）；bridge 与其它 crate 未评估。
- 只测 native（`x86_64-pc-windows-gnu`）；wasm32 未测（本探针 wasm32 本就失败，见 `RESULT.md`）。
- 未评估 API 变更的**语义**影响（例如 `Validate KEM public keys before encapsulating` 是行为/安全相关变更，虽然我们的用例仍通过）。
- 未测量升级所需的**人工工时**；只证明了"是否需要改代码"。

## 7. 复现命令

```bash
# 历史（只取提交图与树，blob 懒加载）
git clone --filter=blob:none --no-checkout https://github.com/signalapp/libsignal <dir>
git -C <dir> log --since=2026-01-01 --format='%H %ad %s' --date=short -- rust/protocol/src
git -C <dir> log -S'initiate_session' --format='%H %ad %s' --date=short -- rust/protocol/src

# 某个 rev 的兼容性（把 probe 复制一份并改 rev；工具链必须显式指定）
cargo +1.98.0-x86_64-pc-windows-gnu check --manifest-path <probe>/Cargo.toml \
  --target-dir <fresh-dir> --example native_call
cargo +1.98.0-x86_64-pc-windows-gnu run --release --manifest-path <probe>/Cargo.toml \
  --target-dir <fresh-dir> --example native_call
```

⚠️ 工具链必须显式指定或从 crate 目录内执行（rustup 按 cwd 解析工具链，见 `e2ee-crypto-core/docs/reproducible-builds.md`）。
