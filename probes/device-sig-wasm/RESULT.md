# device-sig-wasm probe result

ADR 0004 mandatory test 3 (native / WASM signature consistency), Rust side.

## What was built

- `cargo run --bin verify` (native `x86_64-pc-windows-gnu`):
  printed `1fffff`.
- `cargo build --target wasm32-unknown-unknown --release`:
  produced `target/wasm32-unknown-unknown/release/device_sig_wasm_probe.wasm`.
- `node verify.mjs target/wasm32-unknown-unknown/release/device_sig_wasm_probe.wasm 1fffff`
  with Node `v26.4.0`:

```
native mask: 1fffff
wasm   mask: 0x1fffff
expected   : 0x1fffff
native and wasm agree on all 7 vectors
```

## Check mask layout

The probe embeds the same 7 vectors as
`docs/protocol/device-signature-vectors.json` and returns a 21-bit mask:

| bits | check |
|---|---|
| 0..7 | `ed25519-dalek` `verify_strict` succeeds for each vector |
| 7..14 | signature input is canonical definite-length CBOR (ciborium round-trip) and root is an array |
| 14..21 | tampered input, tampered signature and an unrelated public key are all rejected |

`0x1fffff` means all 21 bits are set. The native and wasm32 results agree, so
Ed25519 verification and CBOR decoding produce identical decisions on both
targets. The probe uses `ed25519-dalek` default feature subset
(`fast`, `std`, `zeroize`); it needs no `getrandom`, so no JS glue or
WASM imports are required.
