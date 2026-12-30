# 可复现构建实测报告（e2ee-crypto-core 与 libsignal 探针）

> 实测时间 2026-12-30。范围：ADR 0002 §9.2 门禁 **G3**（libsignal 固定 `rev` 与可复现构建），并顺带实测本 crate 自身产物的可复现性。
> 全部结论来自本机实测命令与产物哈希；**未实测项在第 6 节单列**，不得当作已验证。

## 1. 结论摘要

| 产物 | 默认构建 | 加确定性链接参数后 |
|---|---|---|
| `libe2ee_crypto_core.a`（cgo 实际链接的 staticlib） | ✅ 可复现 | ✅ 可复现（**字节与默认不同**，见 §3.2） |
| `libe2ee_crypto_core.rlib` | ✅ 可复现 | ✅ 可复现（字节与默认不同） |
| `libe2ee_crypto_core.dll.a`（import lib） | ✅ 可复现 | ✅ 可复现（字节不变） |
| `e2ee_crypto_core.dll`（cdylib） | ❌ **不可复现**（每次不同） | ✅ 可复现（`TimeDateStamp = 0`） |
| `e2ee_crypto_core.wasm`（wasm32） | ✅ 可复现 | 未测（wasm 不经 PE 链接器） |
| `liblibsignal_probe.rlib` / `liblibsignal_probe.dll.a` | ✅ 可复现 | ✅ 不变 |
| `libsignal_probe.dll` | ❌ 不可复现 | ✅ 可复现 |

**可复现不是无条件的**：必须同时固定 ① 实际生效的工具链（含组件集合）、② `RUSTFLAGS`、③ 链接时间戳。三者任一变化都会改变产物字节。

## 2. 环境

| 项 | 实测值 |
|---|---|
| host | `x86_64-pc-windows-gnu` |
| cargo / rustc | `cargo 1.98.0 (797e8a9bc 2026-08-05)` / `rustc 1.98.0 (88d9e12ae 2026-08-18)` |
| 仓库固定工具链 | `rust-toolchain.toml`：`channel = "1.98.0"`，`targets = ["x86_64-pc-windows-gnu", "wasm32-unknown-unknown"]`，`profile = "minimal"` |
| 本机已安装工具链 | `stable-x86_64-pc-windows-gnu`（**默认**，已装 `rust-src`）、`1.98.0-x86_64-pc-windows-gnu`（**未装 `rust-src`**） |
| 构建命令 | `cargo build --release --locked --offline`，每次使用**全新** `CARGO_TARGET_DIR`（冷构建） |
| profile | `[profile.release] panic = "abort"`、`lto = true`、`codegen-units = 1` |

## 3. 三个必须固定的输入

### 3.1 工具链（最高风险：版本号相同、产物不同）

rustup 按**当前工作目录**解析工具链，**不看 `--manifest-path`**。本 crate 的 `rust-toolchain.toml` 只在 cwd 位于 crate 目录树内时生效。

受控复现（同一 commit、同一 `--locked --offline`、全新 target 目录）：

| 调用方式 | 实际工具链 | `libe2ee_crypto_core.a` | `libe2ee_crypto_core.rlib` |
|---|---|---|---|
| cwd = crate 目录，`cargo build` | `1.98.0-…`（按 `rust-toolchain.toml`） | 17,271,768 B `E32C6208…` | 259,484 B `854ECA2D…` |
| cwd = 工作区根，`cargo build --manifest-path …` | `stable-…`（**默认，静默切换**） | 17,271,912 B `F1CCE4EB…` | 259,628 B `BFEFAE9A…` |
| cwd = 工作区根，`cargo +1.98.0-x86_64-pc-windows-gnu build --manifest-path …` | `1.98.0-…` | 17,271,768 B `E32C6208…` | 259,484 B `854ECA2D…` |

⇒ 两套工具链的 `rustc --version` **完全相同**（`rustc 1.98.0 (88d9e12ae 2026-08-18)`），**只断言版本号无法发现差异**。

字节级证据（对两次构建的 `libe2ee_crypto_core.rlib` 提取字符串做差集）：31 个依赖 rlib 中 **24 个逐字节一致**（含 `chacha20poly1305`、`ed25519-dalek`、`curve25519-dalek`、`getrandom`、`zeroize` 等全部密码学依赖）；**7 个不同**——本 crate 自身，以及 proc-macro / build-script 宿主 crate（`proc_macro2`、`quote`、`syn`、`semver`、`rustc_version`、`version_check`）。本 crate rlib 内的 std panic 位置字符串不同：

- `stable`：`C:\Users\youfak\.rustup\toolchains\stable-x86_64-pc-windows-gnu\lib/rustlib/src/rust\library\std\src\sync\once.rs`
- `1.98.0`：`/rustc/88d9e12ae178fab0fb5cc050a94da85685d449ea/library\std\src\sync\once.rs`

差异来源是**组件集合不同**（`stable` 装了 `rust-src`，`1.98.0` 未装），不是编译器版本不同。

**已验证的规避手段**：显式 `cargo +<完整工具链名>`，与 cwd 无关（见上表第 3 行）。

### 3.2 `RUSTFLAGS`（会改变 staticlib / rlib 字节）

加 `RUSTFLAGS='-C link-arg=-Wl,--no-insert-timestamp'` 后，**`.a` 与 `.rlib` 的哈希改变而大小不变**：

| 产物 | 无 `RUSTFLAGS` | 有 `RUSTFLAGS` |
|---|---|---|
| `.a` | 17,271,768 B `E32C6208…` | 17,271,768 B `7A514779…` |
| `.rlib` | 259,484 B `854ECA2D…` | 259,484 B `01FA8791…` |
| `.dll.a` | 12,100 B `74ACC9C7…` | 12,100 B `74ACC9C7…`（不变） |

⇒ `RUSTFLAGS` 参与 cargo 的编译单元元数据（`-C metadata`），符号哈希随之变化。**发布构建必须把 `RUSTFLAGS` 原样写入 release manifest 并在 CI 断言**，否则"同一 commit 的产物哈希"没有意义。

### 3.3 链接时间戳（cdylib 默认不可复现）

两次默认构建的 cdylib 长度相同、**只有 3 个字节不同**：

| 产物 | 差异偏移 | 字段 |
|---|---|---|
| `e2ee_crypto_core.dll` | 136、216、1177604 | PE `TimeDateStamp`（`e_lfanew = 128`，字段在 `+8`）、`CheckSum`、第二处时间戳副本 |
| `libsignal_probe.dll` | 136、216、835076 | 同上 |

偏移 136 与时间戳副本处的字节值同步变化（实测），与 `TimeDateStamp` 一致。加 `-C link-arg=-Wl,--no-insert-timestamp` 后：两次构建 **0 字节差异**，`TimeDateStamp = 0`。

## 4. 验证矩阵

固定工具链 `1.98.0-x86_64-pc-windows-gnu`、`--release --locked --offline`、每次全新 target 目录。

### 4.1 本 crate（native，默认链接）

| 产物 | 大小 | SHA256 | 一致构建 |
|---|---|---|---|
| `libe2ee_crypto_core.a` | 17,271,768 | `E32C620876040B56BBBC6C439CE2F04C792A798EFE4B684F64019BC8E8441DFB` | 5 / 5 |
| `libe2ee_crypto_core.rlib` | 259,484 | `854ECA2DC4E7519A7D8F7D232005E70A40F1C64628FA075EC06E9F63580F42C6` | 5 / 5 |
| `libe2ee_crypto_core.dll.a` | 12,100 | `74ACC9C7FC01FE3E7FAF163D97D46F7A3FE91302F682A70F05F4C1FB3665FB39` | 5 / 5 |
| `e2ee_crypto_core.dll` | 1,596,768 | 每次不同（实测 `3E79E00F…` / `1174B475…`） | 0 / 5 |

### 4.2 本 crate（native，确定性链接，2 / 2 一致）

| 产物 | 大小 | SHA256 |
|---|---|---|
| `.a` | 17,271,768 | `7A514779B53CBD7F223C466F0DD0DC25280DD9E56F11DD11BFB1838144C4DEF7` |
| `.rlib` | 259,484 | `01FA879120E71AE6600412720E242725CF8916AA05F9CEBC5902AA6C504C7B51` |
| `.dll.a` | 12,100 | `74ACC9C7FC01FE3E7FAF163D97D46F7A3FE91302F682A70F05F4C1FB3665FB39` |
| `.dll` | 1,596,768 | `63EF526290195CE4FDA40CA1FAB77BA0E6FFDDCF358D64B4862D331C325DC658`（`TimeDateStamp = 0`） |

### 4.3 本 crate（`wasm32-unknown-unknown`）

| 产物 | 大小 | SHA256 | 一致构建 |
|---|---|---|---|
| `e2ee_crypto_core.wasm` | 166,610 | `98E0160FEF16B999B5C996775C8CD94C6A2B0F1783D50B8515F725838D429BE5` | 3 / 3 |

### 4.4 libsignal 探针（`probes/libsignal`）

| 项 | 实测 |
|---|---|
| `Cargo.lock` SHA256 | `8A3FBC50412BDE2D4F074A281738D2D55CF62177721961696599FD798DB621A5` |
| 锁内依赖来源 | `git+https://github.com/signalapp/libsignal?rev=8e12b1526f34313ca1d5a59dcea355e47caecde8#8e12b152…`（**精确固定到 commit**） |
| `liblibsignal_probe.rlib` | 3,494 B `2DD8258C028BC5F9B23EAC79E39FC943574750055455BCCE8DDB1DBB9754C4BE`（6 / 6 一致） |
| `liblibsignal_probe.dll.a` | 1,713,556 B `6D41BCD5D630262CF558BEE837F952E7132723702D625A0474D1854E37888C43`（6 / 6 一致） |
| `libsignal_probe.dll` | 1,341,378 B，默认每次不同；确定性链接后 `129C959DFA09DD2D2E7A624CBFF369AF5F45B43A826047F96F0451FA3675E4CA`（`TimeDateStamp = 0`） |

> 探针 6 次构建中，2 次在固定工具链下完成；此前 4 次以 `--manifest-path` 调用，**其生效工具链未单独断言**。6 次哈希一致，因此该差异不影响"rlib / import lib 可复现"的结论，但**不能**据此声称探针产物与工具链无关。

## 5. 对发布的要求（可复现的充分条件）

1. **必须断言实际生效的工具链**，不能只断言版本号：
   - 在 crate 目录内执行 `rustup show active-toolchain`，或
   - 统一使用 `cargo +1.98.0-x86_64-pc-windows-gnu …`（已实测与 cwd 无关）。
   - 断言必须包含**组件集合**（`rust-src` 是否安装会改变产物）。
2. **必须固定并记录 `RUSTFLAGS`**（含"为空"的情形）。
3. **cdylib 必须确定性链接**（`-C link-arg=-Wl,--no-insert-timestamp`）**或只分发 staticlib / wasm**；否则不得声称 cdylib 可复现。
4. **release manifest 必须记录**：工具链完整名 + 组件、`RUSTFLAGS`、`Cargo.lock` SHA256、每个产物的 SHA256 与大小。
5. 上述任一项缺失时，"同一 commit 产出同一哈希"**不成立**。

## 6. 未验证 / 局限

- 仅在 **Windows + `x86_64-pc-windows-gnu`** 上实测；Linux / macOS / Android / iOS 目标**未测**。
- 仅测 `release` profile 与 `--locked --offline`；`debug` profile、未锁定依赖、联网解析**未测**。
- wasm 只验证到"产物生成且字节可复现"（ADR 0002 §9.6 阶段 4）；**浏览器加载、密码学功能、Native↔WASM 互操作未测**。
- libsignal 的**跨 `rev` API 稳定性**（门禁 G9）**未测**。
- 本报告的断言要求**尚未落地为自动化 CI 检查**（见 T1.9）。

## 7. 复现命令

```bash
# 固定工具链（与 cwd 无关）
cargo +1.98.0-x86_64-pc-windows-gnu build --manifest-path e2ee-crypto-core/Cargo.toml \
  --release --locked --offline
cargo +1.98.0-x86_64-pc-windows-gnu build --manifest-path e2ee-crypto-core/Cargo.toml \
  --release --locked --offline --target wasm32-unknown-unknown

# 确定性链接
RUSTFLAGS='-C link-arg=-Wl,--no-insert-timestamp' \
  cargo +1.98.0-x86_64-pc-windows-gnu build --manifest-path e2ee-crypto-core/Cargo.toml \
  --release --locked --offline

# 每次使用全新 target 目录做冷构建比对
CARGO_TARGET_DIR=e2ee-crypto-core/target/repro-a cargo +1.98.0-x86_64-pc-windows-gnu build \
  --manifest-path e2ee-crypto-core/Cargo.toml --release --locked --offline
```

Windows PowerShell 下 `CARGO_TARGET_DIR` / `RUSTFLAGS` 用 `$env:` 设置，**每个新进程都要重新设置**。
