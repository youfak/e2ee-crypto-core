# openmls wasm32 可行性探针 —— 实测结果

> ADR 0002 §12 门禁 2 的取证。实测时间 2026-12-30。
> 工具链：`rustc 1.98.0`，host `x86_64-pc-windows-gnu`，target `wasm32-unknown-unknown`。

## 结论

**`openmls 0.10.0` 目前无法直接构建为 `wasm32-unknown-unknown` 模块。** 存在两个独立阻塞点，均已实测复现。

## 阻塞点 1 —— `getrandom 0.4` 必须显式选择后端

`openmls` 的依赖树传递引入 `getrandom 0.4.4`。在 `wasm32-unknown-unknown` 上它拒绝构建：

```
error: The wasm32/64-unknown-unknown are not supported by default;
you may need to enable the "wasm_js" crate feature.
--> getrandom-0.4.4/src/backends.rs:175:17
```

即：**这不是可选优化，而是硬性前提**。任何把 openmls 放进 wasm32 的方案都必须先决定随机源后端。

## 阻塞点 2 —— `openmls` 自身引用未解析的 `web_time`

在声明 `getrandom = { version = "0.4", features = ["wasm_js"] }` 之后，编译继续推进到 openmls 自身并失败：

```
error[E0432]: unresolved import `web_time`
 --> openmls-0.10.0/src/key_packages/lifetime.rs:4:5
  |
4 | use web_time::{SystemTime, UNIX_EPOCH};
  |     ^^^^^^^^ use of unresolved module or unlinked crate `web_time`

error[E0432]: unresolved import `web_time`
 --> openmls-0.10.0/src/schedule/message_secrets.rs:6:5
  |
6 | use web_time::SystemTime;
```

共 5 处同类错误。`openmls 0.10.0` 在 wasm 目标上使用了 `web_time`，但该 crate 未进入本探针的依赖图。

## 对架构的影响

1. **`e2ee-crypto-core` 的随机源设计必须调整。** 本仓库 PoC 已经采用"宿主导入 `e2ee_host.e2ee_host_random_fill`"的方案（见 `docs/ffi-contract.md`）。若 MLS 栈强制走 `getrandom` 的 `wasm_js` 后端，则会引入 **wasm-bindgen 的 JS 胶水导入**（`__wbindgen_*` / `__wbg_*`），与"Go WASM 宿主提供随机源"的设计冲突。两者必须二选一或做桥接，不能并存两套随机源。
2. **上游已有 `openmls-wasm` workspace 成员**，它是官方维护的 wasm 入口。本探针直接依赖 `openmls` 而非 `openmls-wasm`，可能正是阻塞点 2 的成因。下一步必须验证 `openmls-wasm` 是否可用于本项目的宿主模型。
3. **本探针只验证了构建，不验证行为。** 编译通过不等于 wasm32 上的 MLS 语义正确。

## 未验证

- `openmls-wasm` 能否在"Go WASM 宿主 + 自定义随机源"模型下工作。
- `mls-rs` 在 `wasm32-unknown-unknown` 上的构建结果（其 workspace 有 `mls-rs-crypto-webcrypto`，但未实测）。
- `libsignal` 在 wasm32 上的构建结果。
- 产物体积与运行时内存。

## 复现方式

```bash
cargo build --manifest-path e2ee-crypto-core/probes/openmls-wasm/Cargo.toml \
  --release --target wasm32-unknown-unknown
```

探针自身不含任何协议行为，`src/lib.rs` 只导出一个常量标记。
