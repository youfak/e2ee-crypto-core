# libsignal WASM 不兼容依赖与 Native 可用性调查

> 实测时间：2026-12-30。工具链：`rustc 1.98.0 (88d9e12ae 2026-08-18)`、`cargo 1.98.0 (797e8a9bc 2026-08-05)`；host `x86_64-pc-windows-gnu`；已安装目标 `wasm32-unknown-unknown`、`x86_64-pc-windows-gnu`。
> 环境：Windows / PowerShell 7.7.1；`CARGO_HOME=C:\Users\youfak\.vfox\sdks\rust/cargo`；crates 源仅 `rsproxy.cn` 镜像。
> 固定依赖：`libsignal-protocol = { git = "https://github.com/signalapp/libsignal", rev = "8e12b1526f34313ca1d5a59dcea355e47caecde8" }`（上游 workspace 版本 `0.110.0`，许可证 `AGPL-3.0-only`，edition 2024，rust-version 1.93.1）。
> 探针：`e2ee-crypto-core/probes/libsignal/`。

## 结论摘要

| # | 调查项 | 实测结论 |
|---|---|---|
| 1 | Native 编译及运行 | ✅ 构建通过；新增 `examples/native_call.rs` 实测完成 PQXDH 建链、双向加解密（`PreKey` 1775 B → 解密一致；`Whisper` 72 B → 解密一致），退出码 0 |
| 2 | Rust API 稳定性 | 固定 `rev` 就是当前上游 `main`（`git ls-remote` 两者同为 `8e12b152...`），当前无差异；但 API 无 semver 保证，近 12 个月 5 次触及 `rust/protocol/src/lib.rs`、35 次触及 `rust/protocol/src`，含 `Refactor 1:1 messaging code`、`SPQR: API changes` 等破坏性改动 |
| 3 | Git revision 固定 | ✅ `Cargo.lock` 4 处记录同一精确 rev，`spqr` 固定 tag `v1.7.1` → `9b848ebb`；`cargo build --locked --offline` 通过；两次 `cargo tree` 输出 SHA-256 相同 |
| 4 | 最小协议依赖集合 | 单聊最小集合 = `libsignal-protocol`（必带 `libsignal-core`、`libsignal-debug`、`signal-crypto`、`spqr`）；**不能通过选子集缩小 WASM 阻塞面**——两个 `getrandom` 都在该最小集合的强制依赖闭包内 |
| 5 | WASM 不兼容依赖来源 | `getrandom 0.3.4` ← `rand_core 0.9.5`（`rand 0.9.5` / `rand_chacha 0.9.0` / `signal-crypto` / `spqr`）；`getrandom 0.4.4` ← `crypto-common 0.2.2`（RustCrypto `aead`/`cipher`/`digest`/`universal-hash` 默认特性） |
| 6 | 浏览器实际运行可行性 | ❌ 未到浏览器；编译期即失败 |
| 6 | 卡在 7 阶段中的哪一个 | **阶段 3 `cargo build`**（阶段 2 `cargo check` 同样失败）；未生成 `.wasm` 产物，阶段 4–7 未触及 |
| 7 | Native 与 Web 密文互操作 | **未验证**（无 WASM 产物） |
| 8 | 持久化及恢复 | **未验证**（Native 示例只使用 `InMemSignalProtocolStore`，未落盘/重载） |
| 9 | 第三方安全审计证据 | 未检索到针对该 `rev`（0.110.0）的第三方安全审计报告；检索到相关但**范围不同**的证据（见第 9 节），取证局限已标注 |

---

## 1. Native 编译及运行

### 1.1 构建复核

```powershell
cargo build --manifest-path e2ee-crypto-core/probes/libsignal/Cargo.toml --release --locked --offline
```

真实输出（依赖已缓存）：

```text
Finished `release` profile [optimized] target(s) in 0.27s
```

原始探针 `RESULT.md` 记录的首轮 release 构建：`x86_64-pc-windows-gnu` 通过，2m22s，产出 `libsignal_probe.dll`（1,341,378 B）。本次未修改探针库代码（`src/lib.rs` 仍只有 `probe_marker()`）。

### 1.2 最小协议调用（新增 `examples/native_call.rs`）

说明：探针 `Cargo.toml` 内新增 `[dev-dependencies] rand = "0.9"`（`rand 0.9.5` 原本已在 `Cargo.lock` 中作为传递依赖存在，未新增 crate 版本；仅用于让 `OsRng` 实现协议 API 要求的 `rand::Rng + CryptoRng`）。示例使用进程内 `InMemSignalProtocolStore` 与一个仅轮询 immediate-ready future 的最小 `block_on`（不引入 async runtime）。

运行命令：

```powershell
cargo run --manifest-path e2ee-crypto-core/probes/libsignal/Cargo.toml --release --example native_call
```

真实输出：

```text
   Compiling libsignal-probe v0.0.0 (E:\Work\projects\go-project\opem-im\e2ee-crypto-core\probes\libsignal)
    Finished `release` profile [optimized] target(s) in 2.30s
     Running `e2ee-crypto-core\probes\libsignal\target\release\examples\native_call.exe`
alice->bob ct type=PreKey bytes=1775
bob decrypted: hello from native libsignal
bob->alice ct type=Whisper bytes=72
alice decrypted: reply from bob
alice identity key bytes=69, bob identity key bytes=69
NATIVE_CALL_OK
```

说明：首次加密出站消息为 `PreKeySignalMessage`（1775 B，包含 Kyber1024 公钥封装与 PQXDH 初链信息），Bob 解密成功后回复为 `SignalMessage`（Whisper，72 B），双向明文一致。**这只证明 Native 构建与内存态协议行为可用**，未验证持久化、多设备、SPQR 状态恢复、互操作。

示例完整源码（`examples/native_call.rs`）：

```rust
//! Minimal native runtime call against the pinned libsignal-protocol rev.
//! Builds a pre-key bundle, establishes a PQXDH session, then encrypts and
//! decrypts a message in both directions using the in-memory stores.
//! Run: cargo run --release --example native_call

use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};
use std::time::SystemTime;

use libsignal_protocol::*;
use rand::rngs::OsRng;
use rand::TryRngCore as _;

/// Minimal executor: the protocol futures used here do no I/O, so polling
/// until Ready is enough; no async runtime is required.
fn block_on<F: Future>(fut: F) -> F::Output {
    let mut fut = pin!(fut);
    loop {
        match fut.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(v) => return v,
            Poll::Pending => std::thread::yield_now(),
        }
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut rng = OsRng.unwrap_err();
    let now = SystemTime::now();
    let now_millis = now
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    // --- Bob ---
    let bob_identity = IdentityKeyPair::generate(&mut rng);
    let mut bob_store = InMemSignalProtocolStore::new(bob_identity, 1234)?;
    let bob_address = ProtocolAddress::new("bob".to_owned(), DeviceId::new(1)?);

    let pre_key_pair = KeyPair::generate(&mut rng);
    let signed_pre_key_pair = KeyPair::generate(&mut rng);
    let kyber_pre_key_pair = kem::KeyPair::generate(kem::KeyType::Kyber1024, &mut rng);

    let signed_pre_key_public = signed_pre_key_pair.public_key.serialize();
    let signed_pre_key_signature = bob_store
        .get_identity_key_pair()
        .await?
        .private_key()
        .calculate_signature(&signed_pre_key_public, &mut rng)?;
    let kyber_pre_key_public = kyber_pre_key_pair.public_key.serialize();
    let kyber_pre_key_signature = bob_store
        .get_identity_key_pair()
        .await?
        .private_key()
        .calculate_signature(&kyber_pre_key_public, &mut rng)?;

    let pre_key_id: PreKeyId = 1.into();
    let signed_pre_key_id: SignedPreKeyId = 2.into();
    let kyber_pre_key_id: KyberPreKeyId = 3.into();

    let bundle = PreKeyBundle::new(
        1234,
        DeviceId::new(1)?,
        Some((pre_key_id, pre_key_pair.public_key)),
        signed_pre_key_id,
        signed_pre_key_pair.public_key,
        signed_pre_key_signature.to_vec(),
        kyber_pre_key_id,
        kyber_pre_key_pair.public_key.clone(),
        kyber_pre_key_signature.to_vec(),
        *bob_store.get_identity_key_pair().await?.identity_key(),
    )?;

    bob_store
        .save_pre_key(pre_key_id, &PreKeyRecord::new(pre_key_id, &pre_key_pair))
        .await?;
    bob_store
        .save_signed_pre_key(
            signed_pre_key_id,
            &SignedPreKeyRecord::new(
                signed_pre_key_id,
                Timestamp::from_epoch_millis(now_millis),
                &signed_pre_key_pair,
                &signed_pre_key_signature,
            ),
        )
        .await?;
    bob_store
        .save_kyber_pre_key(
            kyber_pre_key_id,
            &KyberPreKeyRecord::new(
                kyber_pre_key_id,
                Timestamp::from_epoch_millis(now_millis),
                &kyber_pre_key_pair,
                &kyber_pre_key_signature,
            ),
        )
        .await?;

    // --- Alice ---
    let alice_identity = IdentityKeyPair::generate(&mut rng);
    let mut alice_store = InMemSignalProtocolStore::new(alice_identity, 5678)?;
    let alice_address = ProtocolAddress::new("alice".to_owned(), DeviceId::new(1)?);

    initiate_session(
        &bob_address,
        &alice_address,
        &mut alice_store.session_store,
        &mut alice_store.identity_store,
        &bundle,
        now,
        &mut rng,
    )
    .await?;

    let pt = b"hello from native libsignal";
    let ct = message_encrypt(
        pt,
        &bob_address,
        &alice_address,
        &mut alice_store.session_store,
        &mut alice_store.identity_store,
        now,
        &mut rng,
    )
    .await?;
    let wire = ct.serialize().to_vec();
    println!(
        "alice->bob ct type={:?} bytes={}",
        ct.message_type(),
        wire.len()
    );

    let bob_pt = message_decrypt(
        &ct,
        &alice_address,
        &bob_address,
        &mut bob_store.session_store,
        &mut bob_store.identity_store,
        &mut bob_store.pre_key_store,
        &bob_store.signed_pre_key_store,
        &mut bob_store.kyber_pre_key_store,
        &mut rng,
    )
    .await?;
    assert_eq!(bob_pt, pt);
    println!("bob decrypted: {}", String::from_utf8_lossy(&bob_pt));

    // --- reply: Bob -> Alice ---
    let reply = b"reply from bob";
    let reply_ct = message_encrypt(
        reply,
        &alice_address,
        &bob_address,
        &mut bob_store.session_store,
        &mut bob_store.identity_store,
        now,
        &mut rng,
    )
    .await?;
    println!(
        "bob->alice ct type={:?} bytes={}",
        reply_ct.message_type(),
        reply_ct.serialize().len()
    );
    let alice_pt = message_decrypt(
        &reply_ct,
        &bob_address,
        &alice_address,
        &mut alice_store.session_store,
        &mut alice_store.identity_store,
        &mut alice_store.pre_key_store,
        &alice_store.signed_pre_key_store,
        &mut alice_store.kyber_pre_key_store,
        &mut rng,
    )
    .await?;
    assert_eq!(alice_pt, reply);
    println!("alice decrypted: {}", String::from_utf8_lossy(&alice_pt));

    println!(
        "alice identity key bytes={}, bob identity key bytes={}",
        alice_store.get_identity_key_pair().await?.serialize().len(),
        bob_store.get_identity_key_pair().await?.serialize().len()
    );
    println!("NATIVE_CALL_OK");
    Ok(())
}

fn main() {
    match block_on(run()) {
        Ok(()) => {}
        Err(e) => {
            eprintln!("native_call failed: {e}");
            std::process::exit(1);
        }
    }
}

```

---

## 2. Rust API 稳定性

### 2.1 公开 API 面（`rust/protocol/src/lib.rs`，本地 checkout `8e12b152...`）

- 公开模块：`error`、`incremental_mac`、`kem`、`pqxdh`。
- 公开导出（`pub use`）：
  - 错误/指纹：`SignalProtocolError`、`SessionNotFound`、`Fingerprint`、`DisplayableFingerprint`、`ScannableFingerprint`、`FingerprintError`。
  - 身份与曲线：`IdentityKey`、`IdentityKeyPair`、`KeyPair`、`PrivateKey`、`PublicKey`。
  - 地址/ID：`Aci`、`Pni`、`DeviceId`、`ProtocolAddress`、`ServiceId`、`ServiceIdKind`、`ServiceIdFixedWidthBinaryBytes`。
  - 消息类型：`CiphertextMessage`、`CiphertextMessageType`、`SignalMessage`、`PreKeySignalMessage`、`SenderKeyMessage`、`SenderKeyDistributionMessage`、`PlaintextContent`、`DecryptionErrorMessage`、`KyberPayload`、`extract_decryption_error_message_from_serialized_content`。
  - 会话 API（均为 `async fn`，`#[async_trait(?Send)]`）：`initiate_session`、`process_prekey_bundle`、`message_encrypt`、`message_decrypt`、`message_decrypt_prekey`、`message_decrypt_signal`、`message_decrypt`；记录类型 `SessionRecord`、`PreKeyRecord`、`SignedPreKeyRecord`、`KyberPreKeyRecord`、`PreKeyBundle`、`PreKeyBundleContent` 及各类 ID；存储 trait `IdentityKeyStore`、`SessionStore`、`PreKeyStore`、`SignedPreKeyStore`、`KyberPreKeyStore`、`SenderKeyStore`、`ProtocolStore` 与对应 `InMem*` 实现。
  - 群/发送者密钥（非 MLS）：`SenderKeyRecord`、`group_encrypt`、`group_decrypt`、`create_sender_key_distribution_message`、`process_sender_key_distribution_message`。
  - Sealed sender：`sealed_sender_encrypt`、`sealed_sender_decrypt`、`SenderCertificate`、`ServerCertificate`、`UnidentifiedSenderMessageContent` 等。
  - 其他：`Timestamp`、`ContentHint`。
- 协议调用签名在近期版本明确要求调用方传入 `local_address`、`now: SystemTime` 与 `csprng`（见 `session_management.rs:44-118`、`:186-201`）。

### 2.2 固定 rev 与上游 main 的差异

```powershell
git ls-remote https://github.com/signalapp/libsignal HEAD refs/heads/main
```

真实输出：

```text
8e12b1526f34313ca1d5a59dcea355e47caecde8	HEAD
8e12b1526f34313ca1d5a59dcea355e47caecde8	refs/heads/main
```

即调查时上游 `main` 就是所固定的 `rev`，两者当前无差异。尝试抓取 `https://raw.githubusercontent.com/signalapp/libsignal/main/rust/protocol/src/lib.rs`：首次成功且逐项比对与本地 `rust/protocol/src/lib.rs` 一致（本地规范化后 3500 字符）；后续重试因网络瞬时失败未再抓取。

### 2.3 变更频率与升级成本

```powershell
git -C <checkout>/8e12b15 log --since='2025-12-18' --oneline -- rust/protocol/src/lib.rs | Measure-Object | Select-Object -ExpandProperty Count
git -C <checkout>/8e12b15 log --since='2025-12-18' --oneline | Measure-Object | Select-Object -ExpandProperty Count
git -C <checkout>/8e12b15 log --since='2025-12-18' --oneline -- rust/protocol/src | Measure-Object | Select-Object -ExpandProperty Count
```

真实输出（依次）：`5`、`861`、`35`。

`git log --format='%h %ci %s' -n 12 -- rust/protocol/src/lib.rs` 输出（checkout 完整历史 4597 commits）：

```text
cf148c45f 2026-10-22 17:25:53 -0600 Tahini session management protocol
857c4dca0 2026-08-06 16:49:57 -0700 Remove require_pq_ratio from protocol and bridge.
aeff97723 2026-06-08 18:18:36 -0700 Be more specific with errors in case current session is not found
2486ffe4e 2026-05-08 14:06:24 -0700 SPQR: API changes to allow remote config for archiving non-PQ sessions.
5cf8b0d71 2026-04-13 12:17:27 -0600 Refactor 1:1 messaging code
533d11dd7 2025-10-02 11:32:36 -0700 Remove usePqRatchet from client-facing code, defaulting to always use.
4ea5b762b 2025-09-03 14:22:08 -0400 Format Rust using 2024 edition rules
8fdb2778b 2025-08-15 12:21:25 -0700 protocol: Split FingerprintError out from SignalProtocolError
47a142fde 2025-07-31 09:42:15 -0700 protocol: Generialize has_usable_sender_chain checking
b7b8040e3 2025-06-04 11:18:12 -0700 Integrate post-quantum ratchet SPQR.
9392062a7 2025-04-23 09:16:51 -0400 Return enum from IdentityKeyStore::save_identity
0b47709e9 2024-12-18 10:12:25 -0800 Sink EC key types from libsignal_protocol to libsignal_core::curve
```

评估：
- crate 版本是 `0.1.0`（workspace 版本 `0.110.0`），**无 semver API 稳定承诺**；建链 API 在 2026 年 4 月被整体 async 化/重构（`Refactor 1:1 messaging code`），SPQR 接入又多次改动调用面。
- 升级成本主要不在编译，而在**语义迁移**：API 签名（`local_address`、`now`、async、SPQR 要求）与行为策略会变；每次升级需要重新编译适配层并跑完整回归。
- checkout 无 tag 信息（`git describe --tags` 报 `No names found`），版本对应关系只能由 workspace `Cargo.toml` 的 `0.110.0` 与 `git ls-remote` 确认；正式发布应按 AGENTS.md 记录版本矩阵与许可证（`AGPL-3.0-only`）。

---

## 3. Git revision 固定

`Cargo.toml` 中的固定方式（未改动该行）：

```toml
libsignal-protocol = { git = "https://github.com/signalapp/libsignal", rev = "8e12b1526f34313ca1d5a59dcea355e47caecde8" }
```

`Cargo.lock` 记录（`grep 'source = "git\+https://github.com/signalapp'`）：

```text
line 911: source = "git+https://github.com/signalapp/libsignal?rev=8e12b1526f34313ca1d5a59dcea355e47caecde8#8e12b1526f34313ca1d5a59dcea355e47caecde8"
line 932: 同上
line 947: 同上（libsignal-protocol）
line 1466: 同上（signal-crypto）
line 1504: source = "git+https://github.com/signalapp/SparsePostQuantumRatchet.git?tag=v1.7.1#9b848ebbdc8d27571859806d2d55a56206d95dd3"
```

本地 checkout 提交确认：

```powershell
git -C <checkout>/8e12b15 log -1 --format='%H%n%ci%n%s'
```

```text
8e12b1526f34313ca1d5a59dcea355e47caecde8
2026-12-18 12:53:09 -0800
Implement PQ device provisioning
```

重复构建与依赖图一致性：

```powershell
cargo build --manifest-path ... /Cargo.toml --release --locked --offline
$ a = cargo tree --manifest-path ... --locked --offline --prefix none --edges normal,build,dev | Sort-Object | Out-String
$ b = 同命令
# 在内存中计算 SHA-256 并比较
```

真实输出：

```text
Finished `release` profile [optimized] target(s) in 0.27s
0f130f0a4473d152b4100084fc3eab06c42e29a018802f47824be444d3fb07ea
same=True
lines=294
```

另：唯一 normal 依赖计数 `151`（`cargo tree --locked --offline --prefix none --edges normal | Sort-Object -Unique | Measure-Object -Line`）。

结论：远端 git 依赖被精确固定到 commit（含 `Cargo.lock` 的 `#<sha>` 校验），`--locked --offline` 可复现构建；`spqr` 由上游 workspace 固定为 tag `v1.7.1`，其 commit `9b848ebb...` 也记录在锁文件中。

---

## 4. 最小协议依赖集合

### 4.1 判定

单聊（1:1 Signal）需要的最小 crate 集合就是 **`libsignal-protocol` 本身**。理由：

- 身份、预密钥、PQXDH（`pqxdh`/`kem`）、会话与 Double/Triple Ratchet（`session_management`、`ratchet`、`triple_ratchet`）、指纹校验、sealed sender 都在 `rust/protocol` 内公开导出；`Cargo.toml` 中单聊只需要 `libsignal-protocol`。
- `libsignal-protocol` 强制依赖的 workspace 内 crate：`libsignal-core`、`libsignal-debug`、`signal-crypto`，以及外部 git 依赖 `spqr v1.7.1`（Sparse Post-Quantum Ratchet，`Cargo.toml` `[workspace.dependencies] spqr = { git = ..., tag = "v1.7.1" }`）。
- 探针 `Cargo.lock` 中出现的 libsignal 相关包只有：`libsignal-core`、`libsignal-debug`、`libsignal-protocol`、`signal-crypto`、`spqr`（另有探针自身 `libsignal-probe`）。`zkgroup`、`libsignal-account-keys`、`libsignal-bridge*`、`attest`、`libsignal-keytrans`、`libsignal-message-backup`、`libsignal-net*`、`libsignal-provisioning`、`usernames`、`poksho`、`svrb`、`zkcredential`、`libsignal-cli-utils` 在 `Cargo.lock` 中 **0 命中**（grep 计数为空）。

`cargo tree -p libsignal-protocol --edges normal --depth 1` 的直接依赖（真实输出，31 项）：

```text
libsignal-protocol v0.1.0 (...)
├── aes v0.9.4
├── aes-gcm-siv v0.12.1
├── assert_matches v1.5.0
├── async-trait v0.1.95 (proc-macro)
├── bitflags v2.13.3
├── const-str v1.1.0
├── ctr v0.10.1
├── data-encoding-macro v0.1.22
├── derive-where v1.7.0 (proc-macro)
├── derive_more v2.1.1
├── displaydoc v0.2.7 (proc-macro)
├── hex v0.4.3
├── hkdf v0.13.0
├── hmac v0.13.0
├── indexmap v2.15.0
├── itertools v0.15.0
├── libcrux-ml-kem v0.0.13
├── libsignal-core v0.1.0 (...)
├── libsignal-debug v0.1.0 (...)
├── log v0.4.35
├── prost v0.14.6
├── rand v0.9.5
├── rayon v1.12.0
├── serde v1.0.230
├── sha2 v0.11.3
├── signal-crypto v0.1.0 (...)
├── spqr v1.7.1 (...)
├── subtle v2.6.1
├── thiserror v2.0.27
├── uuid v1.30.0
└── zerocopy v0.8.66
```

### 4.2 能否靠子集缩小 WASM 阻塞面？

**不能。**

- 两个 `getrandom` 版本（第 5 节的精确路径）全部来自 `libsignal-protocol` 自身及其强制 workspace 路径依赖（`libsignal-core`、`signal-crypto`、`spqr`）的依赖闭包；不存在只取部分子 crate 就能完成 1:1 协议绕开它们的路径。
- `libsignal-protocol/Cargo.toml` 的 `[features]` 只有 `kyber768` 与 `mlkem1024`，没有任何特性可以关闭 RustCrypto 的 `getrandom` 默认特性或 `rand 0.9` 的 OS 随机源。
- 因此最小集合 = `libsignal-protocol`，WASM 阻塞面不因“只依赖子集”而缩小；要走通 WASM，需要处理 `getrandom` 后端（自定义后端，或上游兼容补丁/目标侧配置），这与本探针在 openmls 上的结论一致。

---

## 5. WASM 不兼容依赖来源

### 5.1 `getrandom 0.3.4` 精确引入路径

```powershell
cargo tree --manifest-path e2ee-crypto-core/probes/libsignal/Cargo.toml -i getrandom@0.3.4
```

真实输出：

```text
getrandom v0.3.4
└── rand_core v0.9.5
    ├── rand v0.9.5
    │   ├── libsignal-core v0.1.0 (https://github.com/signalapp/libsignal?rev=8e12b152...#8e12b152)
    │   │   ├── libsignal-protocol v0.1.0 (...)
    │   │   │   └── libsignal-probe v0.0.0 (...)
    │   │   └── signal-crypto v0.1.0 (...)
    │   │       └── libsignal-protocol v0.1.0 (...) (*)
    │   ├── libsignal-protocol v0.1.0 (...) (*)
    │   └── spqr v1.7.1 (https://github.com/signalapp/SparsePostQuantumRatchet.git?tag=v1.7.1#9b848ebb)
    │       └── libsignal-protocol v0.1.0 (...) (*)
    ├── rand_chacha v0.9.0
    │   ├── rand v0.9.5 (*)
    │   └── signal-crypto v0.1.0 (...) (*)
    ├── signal-crypto v0.1.0 (...) (*)
    └── spqr v1.7.1 (...) (*)
```

特性来源（`cargo tree -e features -i getrandom@0.3.4 --target wasm32-unknown-unknown`）：`getrandom feature "default"`、`"std"` ← `rand_core` → `rand 0.9.5` 的 `default`/`os_rng`/`thread_rng`（由 `libsignal-core`、`libsignal-protocol`、`spqr`、`signal-crypto` 的默认特性开启）。`rand_core 0.9.5` 的 `os_rng = ["dep:getrandom"]`，`std = ["getrandom?/std"]`。

### 5.2 `getrandom 0.4.4` 精确引入路径

```powershell
cargo tree --manifest-path e2ee-crypto-core/probes/libsignal/Cargo.toml -i getrandom@0.4.4
```

真实输出（节选主干，完整输出含各分支）：

```text
getrandom v0.4.4
└── crypto-common v0.2.2
    ├── aead v0.6.1
    │   └── aes-gcm-siv v0.12.1
    │       └── libsignal-protocol v0.1.0 (...)
    │           └── libsignal-probe v0.0.0 (...)
    ├── cipher v0.5.3
    │   ├── aes v0.9.4
    │   │   ├── aes-gcm-siv v0.12.1 (*)
    │   │   ├── libsignal-protocol v0.1.0 (...) (*)
    │   │   └── signal-crypto v0.1.0 (...)
    │   ├── aes-gcm-siv v0.12.1 (*)
    │   ├── cbc v0.2.1
    │   │   └── signal-crypto v0.1.0 (...) (*)
    │   └── ctr v0.10.1
    │       ├── aes-gcm-siv v0.12.1 (*)
    │       ├── libsignal-protocol v0.1.0 (...) (*)
    │       └── signal-crypto v0.1.0 (...) (*)
    ├── digest v0.11.3
    │   ├── curve25519-dalek v5.1.1 ...
    │   ├── hmac v0.13.0 / hkdf v0.13.0 ...
    │   ├── sha1 v0.11.0
    │   └── sha2 v0.11.3 ...
    └── universal-hash v0.6.1
        └── polyval v0.7.3
            ├── aes-gcm-siv v0.12.1 (*)
            └── ghash v0.6.0
                └── signal-crypto v0.1.0 (...) (*)
```

特性来源（`cargo tree -e features -i getrandom@0.4.4 --target wasm32-unknown-unknown`）：

- `aes-gcm-siv 0.12.1` 的 `default = ["aes", "alloc", "getrandom"]`（其 `Cargo.toml` 第 52–55 行）→ `aead feature "getrandom"` → `crypto-common feature "getrandom"` → `getrandom feature "sys_rng"`。
- `crypto-common 0.2.2` 的 `getrandom = ["rand_core", "dep:getrandom"]`，其可选依赖声明为 `getrandom = { version = "0.4", features = ["sys_rng"] }`。
- 上游 `libsignal-protocol` 与 `signal-crypto` 直接依赖 `aes`、`aes-gcm-siv`、`ctr`、`cbc`、`ghash`、`hkdf`、`hmac`、`sha1`、`sha2`（均用默认特性），于是整条 RustCrypto 0.6 代默认栈把 `getrandom 0.4.4` 拉入。

一句话：**0.3.4 由 `rand 0.9`/`rand_core 0.9`（供 `libsignal-core`、`libsignal-protocol`、`spqr`、`signal-crypto` 的 OS RNG）引入；0.4.4 由 RustCrypto `crypto-common 0.2.2` 的 `getrandom("sys_rng")` 特性（经 `aes-gcm-siv`/`aes`/`ctr`/`cbc`/`ghash`/`sha2` 等，来自 `libsignal-protocol` 与 `signal-crypto`）引入。**

### 5.3 其他 WASM 关注点（静态审查，未编译到该步）

- `rayon 1.12.0` 是 `libsignal-protocol` 直接依赖，源码唯一使用点 `rust/protocol/src/sealed_sender.rs:1585`（`rayon::scope`），同文件 `:1570` 调用 `std::thread::available_parallelism()`（两者均在 sealed sender 多收件人发送路径，无 `cfg` 保护）。`rayon-core 1.13.0/src/lib.rs:25-27` 注释说明 `wasm32-unknown-unknown` / `wasm32-wasi` 线程 APIs 返回 `Unsupported`，rayon 自动进入单线程 fallback，且 fallback 下 `spawn` 的任务“may not execute at all”；`web_spin_lock`/`wasm_sync` 特性在本依赖图中未启用。是否会编译失败/运行异常**未实测**（`target/wasm32-unknown-unknown/release/deps` 中无 `librayon*` rlib，因 getrandom 先失败）。
- `std::time::SystemTime::now()`：`rust/protocol/src/state/kyber_prekey.rs:63` 在 `KyberPreKeyRecord::generate` 内部调用；协议公开 API 一律由调用方传入 `now: SystemTime`（`session.rs`、`session_management.rs`、`timestamp.rs`）。`wasm32-unknown-unknown` 标准库对 `SystemTime::now()` 的支持/是否 panic **未验证**；适配层需要提供可信时间来源。
- `rust/protocol/src` 内未出现 `std::fs` / `std::net` / `std::process` / `File::` / `OpenOptions`（grep 0 命中）；未出现 `cfg(target_arch = "wasm32")` 或任何 wasm 分支（grep 0 命中）→ 上游没有为 `wasm32-unknown-unknown` 做专门适配。
- 已编译通过的 WASM 依赖：`libcrux-ml-kem`、`spqr` 开始编译、`prost`、`serde`、`indexmap` 等在失败前已完成部分编译；`target/wasm32-unknown-unknown/release/deps` 有 42 个 `.rlib` 与 42 个 `.rmeta`，但 `*.wasm` 数量为 **0**。

### 5.4 `getrandom` 后端约束（读取源码所得，未做可行性实验）

- `getrandom 0.3.4`（`registry/src/rsproxy.cn-.../getrandom-0.3.4/src/backends.rs`）：
  - `wasm_js` 后端必须 **同时** 满足 `--cfg getrandom_backend="wasm_js"` 与 `feature = "wasm_js"`（backends.rs 头部 `cfg(getrandom_backend = "wasm_js")` 分支要求 feature；wasm32 默认分支在 `:194` 直接 `compile_error!`）。
- `getrandom 0.4.4`（同路径 `getrandom-0.4.4/src/backends.rs`）：
  - wasm 分支只按 `feature = "wasm_js"` 选择，未启用时在 `:175` `compile_error!`。
- 两者都支持 custom backend：`--cfg getrandom_backend="custom"`，后端调用外部符号 `fn __getrandom_v03_custom(dest: *mut u8, len: usize) -> Result<(), Error>`（`getrandom-0.3.4/src/backends/custom.rs` 与 `getrandom-0.4.4/src/backends/custom.rs` 相同）。这是后续把随机源统一路由到 Go 宿主导入的可行方向，但本调查未实现、未验证。

---

## 6. WASM 构建实测与浏览器可行性判定

### 6.1 命令与真实输出

```powershell
cargo build --manifest-path e2ee-crypto-core/probes/libsignal/Cargo.toml --release --target wasm32-unknown-unknown
```

退出码 101，末段真实输出（去 ANSI 转义）：

```text
   Compiling getrandom v0.4.4
   Compiling getrandom v0.3.4
   Compiling spqr v1.7.1 (...)
   Compiling libsignal-protocol v0.1.0 (...)
error: The wasm32/64-unknown-unknown are not supported by default; you may need to enable the "wasm_js" crate feature. For more information see: https://docs.rs/getrandom/0.4.4/#webassembly-support
   --> C:\Users\youfak\.vfox\sdks\rust/cargo\registry\src\rsproxy.cn-e3de039b2554c837\getrandom-0.4.4\src\backends.rs:175:17

error: The wasm32-unknown-unknown targets are not supported by default; you may need to enable the "wasm_js" configuration flag. Note that enabling the `wasm_js` feature flag alone is insufficient. For more information see: https://docs.rs/getrandom/0.3.4/#webassembly-support
   --> C:\Users\youfak\.vfox\sdks\rust/cargo\registry\src\rsproxy.cn-e3de039b2554c837\getrandom-0.3.4\src\backends.rs:194:17

error: could not compile `getrandom` (lib) due to 1 previous error
warning: build failed, waiting for other jobs to finish...
error: could not compile `getrandom` (lib) due to 1 previous error
```

```powershell
cargo check --manifest-path e2ee-crypto-core/probes/libsignal/Cargo.toml --target wasm32-unknown-unknown
```

退出码 101，输出中同样出现 `getrandom-0.4.4/src/backends.rs:175` 的 `compile_error!` 与 `error: could not compile \`getrandom\` (lib)`。

### 6.2 阶段判定（7 阶段）

| 阶段 | 结果 | 依据 |
|---|---|---|
| 1 依赖解析 | ✅ 成功 | `Cargo.lock` 完整解析并锁定；`cargo tree --locked --offline` 成功，151 个唯一 normal 包 |
| 2 `cargo check` | ❌ 失败 | `getrandom 0.4.4` 编译期 `compile_error!` |
| 3 `cargo build` | ❌ 失败 | `getrandom 0.3.4` 与 `0.4.4` 同时 `compile_error!`；未生成 `.wasm` |
| 4 WASM 产物生成 | ⛔ 未到达 | `target/wasm32-unknown-unknown/release` 下 `*.wasm` 数量 0 |
| 5 浏览器加载 | ⛔ 未到达 | 无产物可加载 |
| 6 密码学功能测试 | ⛔ 未到达 | 无产物 |
| 7 Native-WASM 互操作 | ⛔ 未到达 | 见第 7 节 |

**明确结论：卡在阶段 3 `cargo build`（阶段 2 `cargo check` 同样失败），最远只到“依赖解析成功 + 部分依赖编译”。不得把 Native 编译成功当作 Web 平台支持。**

---

## 7. Native 与 Web 密文互操作

**未验证。** 没有可加载的 WASM 产物，无法把 Native 生成的 `PreKeySignalMessage` / `SignalMessage`（例如 `native_call` 输出的 1775 B / 72 B 密文）交给 WASM 侧解密，也无法反向。

---

## 8. 持久化及恢复

**未验证。** `examples/native_call.rs` 只使用 `InMemSignalProtocolStore`（进程内内存），未测试 `SessionRecord::serialize/deserialize`、身份/预密钥记录落盘、崩溃后 Ratchet/SPQR 状态恢复、重复消息/乱序消息恢复、设备重装与撤销后的状态迁移。上游 API 提供 `serialize`/`deserialize` 入口（如 `SignedPreKeyRecord`、`PreKeyRecord`），但本调查未执行。

---

## 9. 第三方安全审计证据

- 已执行的检索（`web_search`）：
  1. `libsignal security audit 2025 Signal protocol cryptographic audit report SparsePostQuantumRatchet`
  2. `Signal protocol libsignal independent security audit report Cure53 Trail of Bits audit PDF`
  3. `libsignal v0.110.0 release notes 2026 security audit third party`
- 检索所得相关但范围不同的证据：
  - 未找到针对 `rev 8e12b152...` / libsignal `0.110.0` 的第三方安全审计报告。
  - 搜索结果提到 Trail of Bits 曾为 Signal 的“自动密钥验证（automatic key verification / key transparency）”功能提供独立审计（第三方转述页面 `qksq.com/article/trail-of-bits-verify-signal-chats-integrity`，原文链接未直接取得）；范围不是本协议 crate，更不是本 `rev`。
  - Google DeepMind `AlphaProof Code` 对 **libsignal v0.105.4 + spqr v1.6.0** 的 AArch64 Linux 机器码做过形式化验证（一测 1:1 PQXDH/Triple Ratchet 的机密性、前向保密、PCS 等；来源：`https://www.alphaxiv.org/abs/2612.26424`、`https://polbyte.com/en/news/formal-verification-signal-machine-code-alphaproof-code`）。这是**形式化验证而非第三方安全审计**，且版本（v0.105.4 / spqr 1.6.0）、架构（AArch64）与固定 rev（0.110.0 / spqr 1.7.1）不一致，不能直接外推。
  - 搜索结果提及 Signal 与 PQShield/AIST/NYU 对 SPQR 做 ProVerif 形式化分析、实现使用 Cryspen 的 libcrux ML-KEM（如 `https://news.luminustools.org/news/signal-foundation-deploys-post-quantum-end-to-end-ratchet`、`https://isitpq.com/signal`）；这些同样不是针对该 rev 的第三方代码审计。
- **取证局限（必须保留）**：仅通过 `web_search` 公开检索，未访问付费审计库、未穷尽 Signal 官方博客/邮件列表/发行说明原始附件；**“未找到”不等于“不存在”**。若合规要求“针对该 rev 的第三方审计”，应作为未满足项另行取得官方审计原件或委托审计。

---

## 探针目录内的文件变更（本次调查）

- 新增：`e2ee-crypto-core/probes/libsignal/INVESTIGATION.md`（本报告，唯一交付物）。
- 新增（验证用示例）：`e2ee-crypto-core/probes/libsignal/examples/native_call.rs`（第 1.2 节源码）。
- 修改：`e2ee-crypto-core/probes/libsignal/Cargo.toml` 仅追加 `[dev-dependencies] rand = "0.9"`；`Cargo.lock` 仅在 `libsignal-probe` 的依赖列表加入已存在的 `rand 0.9.5`，未新增或升级任何包版本。
- 未修改 `e2ee-crypto-core/` 下 `probes/libsignal/` 之外的任何文件；未修改 `src/lib.rs`。

## 复现命令

```powershell
# Native 构建与最小运行
cargo build --manifest-path e2ee-crypto-core/probes/libsignal/Cargo.toml --release --locked --offline
cargo run   --manifest-path e2ee-crypto-core/probes/libsignal/Cargo.toml --release --example native_call

# WASM（当前失败）
cargo check --manifest-path e2ee-crypto-core/probes/libsignal/Cargo.toml --target wasm32-unknown-unknown
cargo build --manifest-path e2ee-crypto-core/probes/libsignal/Cargo.toml --release --target wasm32-unknown-unknown

# 依赖定位
cargo tree --manifest-path e2ee-crypto-core/probes/libsignal/Cargo.toml -i getrandom@0.3.4
cargo tree --manifest-path e2ee-crypto-core/probes/libsignal/Cargo.toml -i getrandom@0.4.4
cargo tree --manifest-path e2ee-crypto-core/probes/libsignal/Cargo.toml -e features -i getrandom@0.3.4 --target wasm32-unknown-unknown
cargo tree --manifest-path e2ee-crypto-core/probes/libsignal/Cargo.toml -e features -i getrandom@0.4.4 --target wasm32-unknown-unknown
```
