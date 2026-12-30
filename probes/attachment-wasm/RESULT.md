# attachment-wasm probe result

Cross-target check for the attachment container of AGENTS.md section 16.

## What was run

```bash
cargo +1.98.0-x86_64-pc-windows-gnu build --release --locked --offline \
  --target wasm32-unknown-unknown
node probes/attachment-wasm/verify.mjs \
  target/wasm32-unknown-unknown/release/e2ee_crypto_core.wasm
cargo +1.98.0-x86_64-pc-windows-gnu run --example attachment_interop -- \
  <key hex> <aad> <WASM_CONTAINER hex>
```

The module under test is the shipped `wasm32-unknown-unknown` cdylib of
`e2ee-crypto-core`, driven through the real `extern "C"` entry points. It is not
a copy of the logic in a probe crate.

## Result

```
ok   abi version is 1
ok   pinned native container opens
ok   pinned native container yields the pinned plaintext
ok   truncated container is rejected
ok   wrong key is rejected
ok   wasm32 seals a container
ok   wasm32 container reopens on wasm32
ALL CHECKS PASSED
```

The reverse direction was run separately: the container printed as
`WASM_CONTAINER=...` was opened by the native target through
`examples/attachment_interop.rs`, which returned
`PLAINTEXT=000102...939495`, byte for byte the pinned 150 byte plaintext.

## What this establishes

* A container sealed on the native target opens on `wasm32-unknown-unknown`,
  and a container sealed on `wasm32-unknown-unknown` opens on the native
  target. The format and the STREAM framing are therefore identical on both
  targets, which is what an attachment uploaded by a desktop client and
  downloaded by a browser needs.
* Truncation and a wrong key are rejected on the wasm32 target as well, so the
  negative behaviour is not native-only.
* The wasm32 module instantiates with the `e2ee_host.e2ee_host_random_fill`
  import supplied from `crypto.getRandomValues`. A host that omits the import
  fails loudly at instantiation.

## What this does not establish

* The Go WASM host is not exercised here: this probe uses a Node host. The Go
  side must supply the same import and must be verified separately when the
  upload path is wired.
* Only one key, one AAD, one chunk size and two plaintext lengths were checked
  across targets. The native behaviour tests in `tests/attachment.rs` cover the
  boundaries; they are not repeated on wasm32.
* No wasm32 timing or memory measurement was taken.
