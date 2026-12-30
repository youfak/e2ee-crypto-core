# e2ee-crypto-core

Feasibility proof for task **T1.3**: one Rust source tree that builds both a
native static library (linked by Go through cgo) and a `wasm32-unknown-unknown`
module (loaded by Go WASM), behind a versioned C ABI.

It is **not** a shipping protocol. It wires a mature AEAD
(`chacha20poly1305`, Apache-2.0 OR MIT) behind the boundary described in
`docs/ffi-contract.md` and answers three questions with evidence:

1. Can one source tree produce both artifacts? — yes, see `cargo build` below.
2. Can a versioned C ABI cross the boundary without leaking secrets and without
   unwinding a panic into the host? — yes, see `docs/ffi-contract.md` and
   `tests/abi.rs`.
3. Do both targets produce byte-identical ciphertext? — yes, the RFC 8439
   known-answer test in `tests/vectors.rs` passes on both.

No cryptographic primitive, mode or key schedule is implemented in this crate.

## Build

```bash
# native static library + rlib
cargo build --release

# wasm32 module
cargo build --release --target wasm32-unknown-unknown

# tests (the RFC 8439 known-answer test is target independent)
cargo test
```

The toolchain is pinned in `rust-toolchain.toml` (1.98.0, with both targets).

## What is deliberately missing

The key schedule, the ratchet, the group state, the session lifecycle, the
attachment format and the backup format. Those belong to ADR 0002 (T1.4) and to
the phases that follow. Adding them here before the protocol is chosen would be
the "self-invented cryptography" that AGENTS.md section 8.2 forbids.
