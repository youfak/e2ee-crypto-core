# openmls 0.10.0 → wasm32-unknown-unknown 根因复调与可复现配置

> 复调时间：2026-12-30；工具链 `rustc 1.98.0` / host `x86_64-pc-windows-gnu`。
> 证据均来自本机实际命令输出与本地 registry 缓存源码（`C:\Users\youfak\.vfox\sdks\rust\cargo\registry\src\rsproxy.cn-e3de039b2554c837\`）。

## 0. 结论（先说答案）

**根因不是 `getrandom`，也不是“上游不支持 wasm”，而是原探针漏掉了 `openmls` 自己的 `js` feature。**

`openmls 0.10.0` 把 wasm 支持显式门控在 `js` feature 上（`js = ["dep:getrandom", "dep:web-time", "getrandom/wasm_js"]`），并在 `src/lib.rs:172` 放了一条 `compile_error!`。原探针只自己声明了 `getrandom = { features = ["wasm_js"] }`，没有启用 `openmls/js`，于是：

1. `openmls/src/lib.rs:173` 的 `compile_error!` 必然触发；
2. 可选依赖 `web-time` 不在依赖图中，但 `openmls` 的 6 个非测试源文件仍**无条件** `use web_time::...`，所以出现 5 处 `E0432: unresolved import web_time`。

补上 `js` feature 后，`wasm32-unknown-unknown` **可以完整构建出 .wasm 产物**（本报告实测）。

**但**：产物的随机源与时钟都走 wasm-bindgen JS 胶水（`__wbindgen_placeholder__` / `__wbindgen_externref_xform__`），这与本仓库“宿主导入 `e2ee_host.e2ee_host_random_fill`”的模型冲突。用 `getrandom` 的 `custom` 后端可以摘掉随机源那一路，**摘不掉时钟那一路**（`web-time` 在 wasm 上就是 `js_sys::Date::now()` / `performance.now()`）。详见 §1 检查项 9 与 §3。

**结论落在 7 个阶段中的第 4 个（WASM 产物生成成功）**，第 5 阶段（浏览器/JS 运行时实际加载）未达到，因为 wasm-bindgen CLI 未安装且裸产物不可直接实例化（§4）。

---

## 1. 逐项检查结果（9 项）

### 检查项 1 —— `openmls 0.10.0` 的完整 feature 列表与 `js` feature

命令：`web_fetch https://crates.io/api/v1/crates/openmls/0.10.0`（crates.io API，`version.features` 字段）。

关键输出：

```
"license":"MIT", "num":"0.10.0", "yanked":false,
"js":["dep:getrandom","dep:web-time","getrandom/wasm_js"],
"libcrux-provider":["dep:openmls_libcrux_crypto", ...],
"sqlite-provider":["dep:openmls_sqlite_storage", ...],
"test-utils":["dep:serde_json", "dep:itertools", "openmls_rust_crypto/test-utils", "dep:rand", ...],
"virtual-clients-draft":["extensions-draft", "dep:web-time", ...],
...
```

- **结论：`js` feature 存在，且正是 wasm 的开关。** 它一次性做三件事：把 `getrandom`、`web-time` 拉进依赖图，并开启 `getrandom/wasm_js`。
- 原始 feature 全集（crates.io 响应）：`0-8-1-storage-format`, `all-ciphersuites`, `async`, `backtrace`, `content-debug`, `crypto-debug`, `draft-ietf-mls-pq-ciphersuites`, `extensions-draft`, `extensions-draft-test-dependencies`, `fork-resolution`, `generate-kats`, `js`, `libcrux-provider`, `migration-import`, `sqlite-provider`, `targeted-messages-draft`, `test-utils`, `unchecked-conversions`, `virtual-clients-draft`, `virtual-clients-draft-test-dependencies`。**没有 `default`**。

### 检查项 2 —— wasm32 目标与工具链

命令与输出：

```
$ rustup target list --installed
wasm32-unknown-unknown
x86_64-pc-windows-gnu
$ rustc --version
rustc 1.98.0 (88d9e12ae 2026-08-18)
$ cargo --version
cargo 1.98.0 (797e8a9bc 2026-08-05)
```

```
$ rustup component list --installed
cargo-x86_64-pc-windows-gnu
clippy-x86_64-pc-windows-gnu
rust-docs-x86_64-pc-windows-gnu
rust-mingw-x86_64-pc-windows-gnu
rust-src
rust-std-wasm32-unknown-unknown
rust-std-x86_64-pc-windows-gnu
rustc-x86_64-pc-windows-gnu
rustfmt-x86_64-pc-windows-gnu
```

**目标与工具链无问题。** 另注：`openmls 0.10.0` 的 `rust-version = "1.94.0"`，`rustc 1.98.0` 满足。

### 检查项 3 —— `default-features = true` 与 `false` 的差异

命令：`grep '^default' <openmls-0.10.0>/Cargo.toml.orig` → **`No matches found`**；直接读 `Cargo.toml`（规范化后）也无 `default` 键。

**结论：`openmls 0.10.0` 没有默认 feature，`default-features = true` 与 `false` 完全等价。** 原探针写 `default-features = false` 属无害但无作用；不存在“默认 features 拖入不兼容依赖”的问题，拖入 wasm 不兼容依赖的从来只有 `js` 之外没人管的 `getrandom 0.4`（见检查项 4/5）。

### 检查项 4 —— Crypto Provider 的 WASM 兼容性

本地缓存 `openmls_rust_crypto-0.7.0/Cargo.toml`：

```
[dependencies.getrandom]
version = "0.4"
features = ["sys_rng"]
```

- `openmls_rust_crypto 0.7.0` 对 `getrandom 0.4` 是**无条件硬依赖**（且带 `sys_rng`），所以任何用 RustCrypto provider 的 wasm 构建都必须给 `getrandom 0.4` 选后端——这一点原 `RESULT.md` 说的没错。
- 在启用 `openmls/js` 后，`openmls_rust_crypto 0.7.0` **实测可在 wasm32-unknown-unknown 编译并参与链接**（`Compiling openmls_rust_crypto v0.7.0` → `Finished`，见 §3）。
- `openmls_libcrux_crypto`（`openmls` 的 `libcrux-provider` 可选依赖）：crates.io API 返回其 features 为 `draft-ietf-mls-pq-ciphersuites / extensions-draft / legacy-pq-key-derivation / targeted-messages-draft / virtual-clients-draft`，`rust_version 1.94.0`。**本机未实测其 wasm 构建**，且它不在 `openmls` 的 `js` feature 里，是否同样需要 `js` 未经取证。
- 上游 `openmls-wasm`：crates.io API 明确返回 `{"errors":[{"detail":"crate `openmls-wasm` does not exist"}]}`。**它是 GitHub 仓库里的 workspace 成员/示例，不是已发布 crate，不能作为依赖直接 `cargo add`**；本机无法访问 GitHub 拉取其源码，因此其能否适配本项目宿主模型**仍未验证**。

### 检查项 5 —— `getrandom` 0.3 与 0.4 的后端要求差异

本地源码对照（`getrandom-0.3.4/src/backends.rs` vs `getrandom-0.4.4/src/backends.rs`）：

- **0.3.4**：
  ```
  else if #[cfg(getrandom_backend = "wasm_js")] {
      if #[cfg(feature = "wasm_js")] { mod wasm_js; ... }
      else { compile_error!("The \"wasm_js\" backend requires the `wasm_js` feature ..."); }
  }
  ... else if #[cfg(all(target_arch = "wasm32", any(target_os = "unknown", target_os = "none")))] {
      else { compile_error!("... you may need to enable the \"wasm_js\" configuration flag. 
             Note that enabling the `wasm_js` feature flag alone is insufficient."); }
  }
  ```
  即 0.3 **既要 feature 又要 `--cfg getrandom_backend="wasm_js"` 配置标志**。
- **0.4.4**（本依赖树实际版本）：
  ```
  } else if #[cfg(all(target_family = "wasm", any(target_os = "unknown", target_os = "none")))] {
      if #[cfg(feature = "wasm_js")] { mod wasm_js; ... }
      else { compile_error!("The wasm32/64-unknown-unknown are not supported by default; 
             you may need to enable the \"wasm_js\" crate feature."); }
  ```
  **0.4 只需 feature `wasm_js`，不再需要 cfg 标志。**
- 0.4.4 另有 `custom` 后端：`#[cfg(getrandom_backend = "custom")] mod custom;`，其 `custom.rs` 调用 `unsafe extern "Rust" { fn __getrandom_v03_custom(dest: *mut u8, len: usize) -> Result<(), Error>; }`。**这是本项目把随机源接回宿主导入的唯一官方入口**（§3 配置 B 实测）。
- 本依赖树里 `getrandom` 只有 0.4.4 一个版本（`cargo tree` 输出 `getrandom v0.4.4`），不涉及 0.2/0.3 混合。

### 检查项 6 —— 原生文件系统 / SQLite / 线程等依赖

对 `openmls-0.10.0/src` 全文 grep `std::fs|std::thread|std::net|sqlite|rayon::|std::time::Instant|SystemTime::now`：

- `std::fs` / `sqlite` 只出现在 **KAT/测试** 文件和 `sqlite-provider` 可选 feature 的测试中（如 `storage/kat_storage_stability.rs`、`group/mls_group/tests_and_kats/tests/*`），**非测试路径不含**。`openmls_sqlite_storage` 只在 `sqlite-provider` feature 下引入，本探针未启用。
- `std::thread::sleep` 只出现在 `tests_and_kats/tests/past_secrets.rs`。
- **`rayon` 是 `openmls` 的无条件依赖**（`[dependencies.rayon] version = "^1.12.0"`），在 `treesync/treekem.rs:14` 与 `treesync/node/parent_node.rs:7` 使用 `rayon::prelude::*`。wasm32 上它**能编译**（`Compiling rayon v1.12.0`, `Compiling rayon-core v1.13.0`），`rayon-core` 在 wasm 下走 `use wasm_sync as sync;` 的单线程回退（`rayon-core-1.13.0/src/lib.rs:103`），不创建 OS 线程。
- 时间源：`openmls` 6 个非测试文件 `use web_time::...`（见检查项 1/根因），wasm 上即 JS `Date.now()`/`performance.now()`（`web-time-1.1.0/src/time/js.rs`、`system_time.rs:21`），见检查项 9。

**结论：没有 wasm 不可用的 fs/sqlite/线程传递依赖；rayon 编译通过但为单线程语义。**

### 检查项 7 —— 传递依赖与 feature 统一（`cargo tree -e features`）

关键实验：**原探针与修复后的探针，`getrandom` 的 feature 集合完全相同，都带 `wasm_js`**：

```
--- with-js ---
├── getrandom feature "sys_rng"
└── getrandom feature "wasm_js"
--- parent ---
├── getrandom feature "sys_rng"
└── getrandom feature "wasm_js"
```

因此**不是 feature 统一导致的问题**：原探针自己声明了 `getrandom = { version = "0.4", features = ["wasm_js"] }`，已经把 `wasm_js` 统一进了依赖图，构建仍失败。差异只在 `openmls feature "js"`：

```
(with-js 依赖图)
openmls v0.10.0
│   ├── openmls feature "js"
│   │   └── ... openmls feature "getrandom"
└── openmls feature "openmls_rust_crypto"
```

`openmls/js` → `dep:web-time`。原探针树中没有 `web-time`（`cargo tree` 父探针无该节点），所以 openmls 源码里的 `use web_time` 无解——这就是 `E0432` 的直接成因。

### 检查项 8 —— wasm-bindgen 及相关工具版本

- 依赖树实际版本：`wasm-bindgen v0.2.131`、`wasm-bindgen-macro v0.2.131`、`wasm-bindgen-shared v0.2.131`、`js-sys v0.3.108`（`getrandom 0.4.4` 的 `wasm_js = ["dep:wasm-bindgen", "dep:js-sys"]` 引入；`js-sys` 仅在 `target_feature="atomics"` 时需要，本构建未启用 atomics）。
- 本机 CLI：
  ```
  $ cargo install --list
  (空输出)
  ```
  `wasm-bindgen` CLI、`wasm-objdump` **均未安装**；Node.js `v26.4.0` 可用；Python 可用；Go 可用；`rustup component list` 无 wasm-bindgen。
- 版本对齐提醒：若后续要在 JS 运行时装产物，**wasm-bindgen CLI 必须固定为 `0.2.131`**，与依赖树一致；这个版本目前**未锁定在 `e2ee-crypto-core/rust-toolchain.toml`**（该文件只锁定 rustc 1.98.0 与两个 target）。

### 检查项 9 —— Go WASM 与 Rust WASM 的桥接冲突

本项目既有设计（只读核对，未改动）：`e2ee-crypto-core/src/rng.rs:31` 声明 `fn e2ee_host_random_fill(out: *mut u8, len: usize) -> i32;`，`docs/adr/0002-crypto-protocol-and-cipher-suites.md:94` 记录 wasm 导入为 `e2ee_host.e2ee_host_random_fill`。

本报告两种构建配置各自的 wasm 导入段（自写解析脚本 `with-js/inspect_imports.py` 读取 import section；并用 Node 的 `WebAssembly.Module.imports` 交叉验证）：

- **`openmls/js` + 默认 `getrandom/wasm_js`**（`with-js`）：
  ```
  __wbindgen_externref_xform__ :: __wbindgen_externref_statics_end
  __wbindgen_placeholder__   :: __wbindgen_object_drop_ref
  __wbindgen_placeholder__   :: __wbg_getRandomValues_2dd18d196cda08aa
  __wbindgen_placeholder__   :: __wbindgen_describe
  __wbindgen_externref_xform__ :: __wbindgen_externref_table_set_null
  __wbindgen_externref_xform__ :: __wbindgen_externref_table_grow
  ```
  随机源= `__wbg_getRandomValues_*`（wasm-bindgen 胶水，最终指向 JS `globalThis.crypto.getRandomValues`，见 `getrandom-0.4.4/src/backends/wasm_js.rs`），**没有任何 `e2ee_host` 导入**。
- **`openmls/js` + `getrandom` `custom` 后端**（`with-js-custom-rng`）：
  ```
  e2ee_host :: e2ee_host_random_fill                    <-- 宿主导入，符合既有设计
  __wbindgen_placeholder__   :: __wbg_now_6ee7c0d30965adb1  <-- web-time 的 Date.now()
  __wbindgen_placeholder__   :: __wbindgen_object_drop_ref
  __wbindgen_placeholder__   :: __wbindgen_describe
  __wbindgen_placeholder__   :: __wbg___wbindgen_jspi_spawn_poll_b93e9cecfa386611
  __wbindgen_placeholder__   :: __wbg___wbindgen_throw_a69a1cfc42edeaa0
  __wbindgen_externref_xform__ :: __wbindgen_externref_statics_end
  __wbindgen_externref_xform__ :: __wbindgen_externref_table_set_null
  __wbindgen_externref_xform__ :: __wbindgen_externref_table_grow
  ```
  **随机源冲突解决了（只剩 `e2ee_host.e2ee_host_random_fill`），但 `web-time` 仍拖入 wasm-bindgen 胶水，不能做到“纯宿主导入”。**

这两种配置都要求 wasm-bindgen CLI 后处理，因为裸 rustc 输出含 `__wbindgen_externref_xform__` 等占位导入；**不能直接把裸 .wasm 交给 Go WASM 宿主**。

---

## 2. 根因判定

| 项 | 判定 |
|---|---|
| 原 `RESULT.md` 阻塞点 1（`getrandom 0.4` 要求显式后端） | **事实成立**，但只是表象之一 |
| 原 `RESULT.md` 阻塞点 2（openmls 未解析 `web_time`） | **成立，但归因错误**：不是“openmls 坏了/未上游修复”，而是探针未启用 `openmls/js` |
| 真根因 | **探针依赖声明缺少 `openmls/js` feature**；上游已在 `openmls-0.10.0/src/lib.rs:172-173` 用 `compile_error!` 明确要求它，且 `js` 同时负责 `dep:web-time` + `dep:getrandom` + `getrandom/wasm_js` |
| 是否为上游缺陷 | **否**。`js` feature 是官方门控，`src/key_packages/lifetime.rs:4`、`src/components/vc_derivation_info.rs:17`、`src/schedule/message_secrets.rs:6`、`src/group/mls_group/config.rs:33`、`src/group/mls_group/past_secrets.rs:6`、`src/group/mls_group/mod.rs:57` 的 `use web_time::...` 是无条件的，所以只要开 `js` 就都能解析 |
| 遗留的架构问题 | 产物随机源/时钟依赖 wasm-bindgen JS 胶水，与本项目“宿主导入 `e2ee_host.e2ee_host_random_fill`”模型冲突；`custom` 后端只能消除随机源这一路，时钟仍走 `web-time` → `js_sys::Date::now()`（§1 检查项 9） |
| 结论 | **可行构建配置存在**（§3），但只到“产物生成”；运行时装载体与单一随机源仍需架构决策 |

---

## 3. 最小可复现配置与实测命令

本次在 `e2ee-crypto-core/probes/openmls-wasm/` 下新建了两个子 crate（未改动任何既有文件）：

```
e2ee-crypto-core/probes/openmls-wasm/
├── Cargo.toml                    原探针（保持原样，用于复现失败）
├── RESULT.md                     原结论（保持原样，未修改）
├── INVESTIGATION.md              本报告
├── with-js/                      可行配置 A：openmls/js + getrandom wasm_js
│   ├── Cargo.toml
│   ├── Cargo.lock
│   ├── inspect_imports.py        wasm import section 解析脚本（仅 stdlib）
│   └── src/lib.rs
└── with-js-custom-rng/           备选配置 B：openmls/js + getrandom custom 后端 → 宿主导入
    ├── Cargo.toml
    ├── Cargo.lock
    └── src/lib.rs
```

### 配置 A：`with-js/Cargo.toml`（实测通过）

```toml
[workspace]

[package]
name = "openmls-wasm-js-probe"
version = "0.0.0"
edition = "2021"
publish = false

[dependencies]
openmls = { version = "0.10", default-features = false, features = ["openmls_rust_crypto", "js"] }
openmls_rust_crypto = "0.7"
openmls_basic_credential = "0.7"
openmls_traits = "0.7"
getrandom = "0.4"

[lib]
crate-type = ["cdylib", "rlib"]
```

> `openmls/js` 已自带 `getrandom/wasm_js`；单独再写 `getrandom = { version = "0.4", features = ["wasm_js"] }` 是冗余但无害的。`[workspace]` 是因为父探针是空的 workspace root，子 crate 必须自证不属于它。

实测命令与结果：

```
$ cargo build --manifest-path e2ee-crypto-core/probes/openmls-wasm/with-js/Cargo.toml \
      --release --target wasm32-unknown-unknown
   Compiling getrandom v0.4.4
   Compiling wasm-bindgen v0.2.131
   Compiling rayon-core v1.13.0
   Compiling rayon v1.12.0
   Compiling js-sys v0.3.108
   Compiling openmls_basic_credential v0.7.0
   Compiling openmls_rust_crypto v0.7.0
   Compiling web-time v1.1.0
   Compiling openmls v0.10.0
   Compiling openmls-wasm-js-probe v0.0.0 (...\probes\openmls-wasm\with-js)
    Finished `release` profile [optimized] target(s) in 1m 14s
(exit 0)
```

产物：`with-js/target/wasm32-unknown-unknown/release/openmls_wasm_js_probe.wasm`（37108 字节，导出了 `probe_fill_random` 使 getrandom 路径未被裁掉）。

native 目标同样通过（`openmls/js` 在原生端无害，`web-time` 在非 wasm 下转发到 `std::time`）：

```
$ cargo check --manifest-path e2ee-crypto-core/probes/openmls-wasm/with-js/Cargo.toml
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 27.95s
(exit 0)
```

原探针（对照，失败）：

```
$ cargo build --manifest-path e2ee-crypto-core/probes/openmls-wasm/Cargo.toml \
      --release --target wasm32-unknown-unknown
error: In order for OpenMLS to build for WebAssembly, JavaScript APIs must be available ... 
       This can be signalled by setting the `js` feature on OpenMLS.
   --> ...\openmls-0.10.0\src\lib.rs:173:1
error[E0432]: unresolved import `web_time`
  --> ...\openmls-0.10.0\src\group\mls_group\config.rs:33:5
error[E0432]: unresolved import `web_time`
 --> ...\openmls-0.10.0\src\group\mls_group\past_secrets.rs:6:5
error[E0432]: unresolved import `web_time`
 --> ...\openmls-0.10.0\src\key_packages\lifetime.rs:4:5
error[E0432]: unresolved import `web_time`
 --> ...\openmls-0.10.0\src\schedule\message_secrets.rs:6:5
error: could not compile `openmls` (lib) due to 5 previous errors
(exit 101)
```

> 注：这里有 1 条 `compile_error!` + 4 条 `E0432`（旧 `RESULT.md` 记的“5 处 E0432”实为“1 条 compile_error + 4 条 E0432”，rustc 报“5 previous errors”）。

### 配置 B：`with-js-custom-rng/Cargo.toml`（实测通过，随机源走宿主导入）

```toml
[workspace]

[package]
name = "openmls-wasm-custom-rng-probe"
version = "0.0.0"
edition = "2021"
publish = false

[dependencies]
openmls = { version = "0.10", default-features = false, features = ["openmls_rust_crypto", "js"] }
openmls_rust_crypto = "0.7"
openmls_basic_credential = "0.7"
openmls_traits = "0.7"
getrandom = "0.4"
web-time = "1.1"

[lib]
crate-type = ["cdylib", "rlib"]
```

`with-js-custom-rng/src/lib.rs` 定义 getrandom `custom` 后端要求的 shim：

```rust
#[cfg(target_arch = "wasm32")]
#[link(wasm_import_module = "e2ee_host")]
extern "C" {
    fn e2ee_host_random_fill(out: *mut u8, len: usize) -> i32;
}

#[no_mangle]
pub unsafe extern "Rust" fn __getrandom_v03_custom(
    dest: *mut u8,
    len: usize,
) -> Result<(), getrandom::Error> {
    #[cfg(target_arch = "wasm32")]
    {
        let status = unsafe { e2ee_host_random_fill(dest, len) };
        if status == 0 { Ok(()) } else { Err(getrandom::Error::new_custom(1)) }
    }
    #[cfg(not(target_arch = "wasm32"))]
    { let _ = (dest, len); Err(getrandom::Error::UNSUPPORTED) }
}
```

实测命令与结果：

```
$ $env:CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUSTFLAGS = '--cfg getrandom_backend="custom"'
$ cargo build --manifest-path e2ee-crypto-core/probes/openmls-wasm/with-js-custom-rng/Cargo.toml \
      --release --target wasm32-unknown-unknown
   Compiling web-time v1.1.0
   Compiling openmls v0.10.0
   Compiling openmls-wasm-custom-rng-probe v0.0.0 (...)
    Finished `release` profile [optimized] target(s) in 45.12s
(exit 0)

产物：with-js-custom-rng/target/wasm32-unknown-unknown/release/openmls_wasm_custom_rng_probe.wasm（561638 字节）
imports:
  e2ee_host :: e2ee_host_random_fill
  __wbindgen_placeholder__ :: __wbg_now_6ee7c0d30965adb1
  __wbindgen_placeholder__ :: __wbindgen_object_drop_ref
  __wbindgen_placeholder__ :: __wbindgen_describe
  __wbindgen_placeholder__ :: __wbg___wbindgen_jspi_spawn_poll_b93e9cecfa386611
  __wbindgen_placeholder__ :: __wbg___wbindgen_throw_a69a1cfc42edeaa0
  __wbindgen_externref_xform__ :: __wbindgen_externref_statics_end / __wbindgen_externref_table_set_null / __wbindgen_externref_table_grow
```

若要在 Cargo 项目里固化这个标志，应在 `e2ee-crypto-core/.cargo/config.toml`（或等价位置）写：

```toml
[target.wasm32-unknown-unknown]
rustflags = ['--cfg', 'getrandom_backend="custom"']
```

> 注意：`--cfg getrandom_backend="custom"` 作用于整棵依赖树，会同时影响宿主编译目标之外的 crate；只能用 target 级配置（如上），不要用全局 `RUSTFLAGS` 影响 host proc-macro 编译。

---

## 4. 验证阶段判定（7 阶段，事实界限）

| # | 阶段 | 状态 | 证据 |
|---|---|---|---|
| 1 | 依赖解析成功 | ✅ | `Locking 173 packages to latest compatible versions`；`cargo tree --target wasm32-unknown-unknown` 正常输出 |
| 2 | `cargo check` 成功 | ✅ | 配置 A native `cargo check` exit 0；wasm 侧 `cargo build` 内含 check 全通过（含 `openmls_rust_crypto`、`rayon`、`getrandom` 的 wasm 编译单元） |
| 3 | `cargo build` 成功 | ✅ | `Finished release profile ... in 1m 14s`（配置 A）、`45.12s`（配置 B），exit 0 |
| 4 | WASM 产物生成成功 | ✅（**当前到达的阶段**） | `openmls_wasm_js_probe.wasm` 37108 B、`openmls_wasm_custom_rng_probe.wasm` 561638 B，import section 可解析 |
| 5 | 浏览器/JS 运行时实际加载成功 | ❌ 未达到 | 见下；`wasm-bindgen` CLI 未安装（`cargo install --list` 为空）；用 Node v26.4.0 以空 imports 实例化即失败：`TypeError: WebAssembly.Instance(): Import #0 "__wbindgen_externref_xform__": module is not an object or function`；配置 B 则是 `Import #0 "e2ee_host": module is not an object or function`。裸 rustc 产物**必须**经 wasm-bindgen CLI（0.2.131）后处理并配合 JS 胶水才能实例化 |
| 6 | 密码学功能测试成功 | ❌ 未做 | 探针只导出随机填充与时钟探针，不含 MLS 群组操作 |
| 7 | Native 与 WASM 跨平台互操作成功 | ❌ 未做 | 需要先有阶段 5 的运行时 |

---

## 5. 未验证项与后续门禁（交给维护者决策）

1. **随机源单一化方案二选一**（架构决策，不由本探针代决）：
   - A. 用 `openmls/js` 默认的 `wasm_js` 后端：构建最简，但随机源是 wasm-bindgen 胶水 → JS `crypto.getRandomValues`，且必须装 wasm-bindgen CLI；与“宿主导入”模型冲突；
   - B. `openmls/js` + `getrandom` `custom` 后端 shim → `e2ee_host.e2ee_host_random_fill`（本报告 §3 配置 B，已实测可构建）；随机源统一到宿主导入，但时钟仍要走 `web-time` → wasm-bindgen `__wbg_now_*`，需要宿主同时提供 wasm-bindgen 胶水（或再评估对 openmls 时间的兼容补丁，本报告未做，且补丁属“经审查的上游兼容补丁”范围，需人审）。
2. **wasm-bindgen CLI 0.2.131 的引入与版本锁定**（当前未安装、`rust-toolchain.toml` 未锁），以及 CI 中的 `wasm-bindgen --target web` 后处理步骤。
3. **`openmls-wasm` 上游 workspace 成员**：crates.io 无此 crate；本地无法访问 GitHub 拉取源码，**其宿主模型兼容性未验证**。
4. **`openmls_libcrux_crypto`（`libcrux-provider`）**：仅取得 crates.io feature/rust-version 元数据，未实测 wasm 构建；若考虑替换 RustCrypto provider，需单独门禁。
5. **阶段 5–7 未验证**：浏览器加载、MLS 群组加解密功能测试、Native↔WASM 互操作。编译成功 ≠ 正式平台支持，本报告不声称任何平台已可用。

---

## 6. 本次新建文件（全部位于 `e2ee-crypto-core/probes/openmls-wasm/` 内）

| 路径 | 用途 |
|---|---|
| `INVESTIGATION.md` | 本报告 |
| `with-js/Cargo.toml`、`with-js/Cargo.lock`、`with-js/src/lib.rs` | 配置 A 探针 |
| `with-js/inspect_imports.py` | wasm import section 解析脚本（纯 Python stdlib） |
| `with-js-custom-rng/Cargo.toml`、`with-js-custom-rng/Cargo.lock`、`with-js-custom-rng/src/lib.rs` | 配置 B 探针 |
| `with-js/target/`、`with-js-custom-rng/target/` | 本次构建产物（可删） |

未修改 `e2ee-crypto-core/` 的其它文件、未修改 `RESULT.md`、未修改任何 docs/AGENTS.md/其它仓库文件。
