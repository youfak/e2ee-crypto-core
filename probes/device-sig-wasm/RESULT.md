# device-sig-wasm probe result

ADR 0004 mandatory test 3 (native / WASM signature consistency), Rust side.

## What was built

- `cargo run --bin verify` (native):
  printed `7ffffff`.
- `cargo build --target wasm32-unknown-unknown --release`:
  produced `target/wasm32-unknown-unknown/release/device_sig_wasm_probe.wasm`.
- `node verify.mjs target/wasm32-unknown-unknown/release/device_sig_wasm_probe.wasm 7ffffff`
  with Node `v26.4.0`:

```
native mask: 7ffffff
wasm   mask: 0x7ffffff
expected   : 0x7ffffff
native and wasm agree on all 9 vectors
```

## Check mask layout

The probe embeds the same 9 vectors as
`docs/protocol/device-signature-vectors.json` and returns a 27-bit mask:

| bits | check |
|---|---|
| 0..9 | `ed25519-dalek` `verify_strict` succeeds for each vector |
| 9..18 | signature input is canonical definite-length CBOR (ciborium round-trip) and root is an array |
| 18..27 | tampered input, tampered signature and an unrelated public key are all rejected |

`0x7ffffff` means all 27 bits are set. The native and wasm32 results agree, so
Ed25519 verification and CBOR decoding produce identical decisions on both
targets. The probe uses `ed25519-dalek` default feature subset
(`fast`, `std`, `zeroize`); it needs no `getrandom`, so no JS glue or
WASM imports are required.
