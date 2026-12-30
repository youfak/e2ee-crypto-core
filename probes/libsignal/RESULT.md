# libsignal 可行性探针 —— 实测结果

> ADR 0002 §9.2 专项验证第 1 项（libsignal 的 Native 及 WASM 可行性）与第 2 项（API 稳定性及版本锁定）的取证。
> 实测时间 2026-12-30。工具链：`rustc 1.98.0`，host `x86_64-pc-windows-gnu`。

## 依赖固定方式

libsignal **不在 crates.io**，因此按 ADR 0002 §8 第 3 项用 git 依赖并固定 `rev`：

```toml
libsignal-protocol = { git = "https://github.com/signalapp/libsignal", rev = "8e12b1526f34313ca1d5a59dcea355e47caecde8" }
```

`rev` = `8e12b1526f34313ca1d5a59dcea355e47caecde8`，提交日期 2026-12-18，提交信息 "Implement PQ device provisioning"。

⚠️ crates.io 上的 `libsignal-protocol`（2019，v0.1.0，`Michael-F-Bryan/libsignal-protocol-rs`）**不是** Signal 官方产物，禁止误用。本探针用的是官方仓库。

## 结果

| 项 | 结果 |
|---|---|
| Native 构建（`x86_64-pc-windows-gnu`，release） | ✅ **通过**，2m22s，产出 `libsignal_probe.dll`（1,341,378 B） |
| wasm32 构建（`wasm32-unknown-unknown`，release） | ❌ **失败** |

## 关键正面发现：Triple Ratchet 已有现成基础

编译输出包含：

```
Compiling spqr v1.7.1 (https://github.com/signalapp/SparsePostQuantumRatchet.git?tag=v1.7.1#9b848ebb)
```

即官方 `libsignal` 依赖 **SPQR（Sparse Post-Quantum Ratchet）**。

⇒ 维护者"**优先验证成熟实现中的 Triple Ratchet**"的要求在 libsignal 上**有现成基础**，不需要自研 Ratchet。后续必须实测其行为与状态持久化，而不是只看它存在。

## 关键负面发现：wasm32 被随机源后端阻塞

失败原因与 openmls 同类，但更复杂 —— 依赖树**同时**引入两个 `getrandom` 版本：

```
error: The wasm32-unknown-unknown targets are not supported by default;
you may need to enable the "wasm_js" configuration flag.
Note that enabling the `wasm_js` feature flag alone is insufficient.
   --> getrandom-0.3.4/src/backends.rs:194:17

error: The wasm32/64-unknown-unknown are not supported by default;
you may need to enable the "wasm_js" crate feature.
   --> getrandom-0.4.4/src/backends.rs:175:17
```

两点必须注意：

1. **`getrandom 0.3` 需要的不只是 feature，而是一个配置标志**（`Note that enabling the wasm_js feature flag alone is insufficient`）。这意味着构建脚本必须显式声明，否则 CI 与本地构建会得到不同结果。
2. **`wasm_js` 后端会把随机源接到 wasm-bindgen 的 JS 胶水导入**（`__wbindgen_*` / `__wbg_*`），与本仓库 `e2ee-crypto-core` 已采用的"宿主导入 `e2ee_host.e2ee_host_random_fill`"设计冲突。

## 与 openmls 的对照：同一堵墙

| 栈 | wasm32 阻塞点 |
|---|---|
| `openmls 0.10.0` | `getrandom 0.4.4` 后端 + 自身 5 处 `unresolved import web_time` |
| `libsignal`（rev `8e12b152`） | `getrandom 0.3.4`（需配置标志）+ `getrandom 0.4.4`（需 feature） |

⇒ **两套候选栈在 wasm32 上撞的是同一堵墙：随机源后端。** T1.8 必须先解决它，两条路径：

1. **为两套栈注册 `getrandom` 的 custom backend**，把随机源统一路由到宿主导入 —— 架构上最干净，单一随机源、无 JS 胶水依赖，**应作为首选**；
2. 接受 `wasm_js` 后端，由 Go WASM 宿主提供 wasm-bindgen 导入 —— 引入对 JS 胶水的强耦合，**需维护者另行批准**。

**禁止同时存在两套随机源。**

## 未验证

- `getrandom` custom backend 在两套栈上的实际可行性（本探针未实现）。
- libsignal 的 Rust API 稳定性 —— **已于 2026-12-30 实测**，见 `API_STABILITY.md`：抽样 9 个 `rev`，本项目依赖的 API 表面自 `cf148c45`（2026-10-22）起存在并可编译运行，此前抽样 `rev` 全部失败。
- libsignal 在 Android JNI / iOS Swift / 桌面 C ABI 上的最小可用产物与体积。
- SPQR 的行为、状态持久化与崩溃恢复。
- PQXDH 握手的实测行为。
- 多设备（Sesame 或等效机制）的对齐方式。

## 复现方式

```bash
# native
cargo build --manifest-path e2ee-crypto-core/probes/libsignal/Cargo.toml --release
# wasm32（当前失败）
cargo build --manifest-path e2ee-crypto-core/probes/libsignal/Cargo.toml \
  --release --target wasm32-unknown-unknown
```

探针自身不含任何协议行为，`src/lib.rs` 只导出一个常量标记。
