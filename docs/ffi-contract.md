# e2ee-crypto-core FFI contract

ABI version: **1** (`e2ee_core_abi_version()`)

This document describes the boundary between the Rust crate and its host (Go
through cgo on native platforms, Go WASM on the Web). It implements the
requirements of AGENTS.md section 53 for a C ABI: version query, buffer
ownership, thread and callback lifetime, and error mapping.

## Versioning

The host must call `e2ee_core_abi_version()` once at load time and compare it
with the version it was compiled against. On a mismatch it must refuse to use
the library and show an update prompt; it must not fall back to plaintext.

`ABI_VERSION` changes when a signature, an ownership rule or an error code
changes. Adding a function does not change it.

## Memory ownership

| Function | Ownership |
|---|---|
| `e2ee_core_alloc(len)` | Returns a buffer the caller owns. Release with `e2ee_core_dealloc(ptr, len)` using the **same** `len`. A zero length returns a non-null dangling pointer that `dealloc` accepts. |
| `e2ee_core_aead_seal` / `e2ee_core_aead_open` | Output buffers are **caller-owned**. The library never allocates for them and never frees them. |
| Input pointers | Borrowed for the duration of the call only. The library keeps no reference. |

No function frees memory it did not allocate, and no function returns memory the
host has to free on the AEAD path. This keeps the boundary free of
cross-allocator frees, which is the failure mode that produces heap corruption
in a mixed Go/Rust process.

## Error codes

| Code | Name | Meaning |
|---|---|---|
| 0 | `E2EE_ERR_OK` | Success |
| -1 | `E2EE_ERR_NULL_POINTER` | A required pointer argument was null |
| -2 | `E2EE_ERR_BUFFER_TOO_SMALL` | The output buffer cannot hold the result |
| -3 | `E2EE_ERR_INVALID_KEY_LEN` | Key length is not 32 |
| -4 | `E2EE_ERR_INVALID_NONCE_LEN` | Nonce length is not 12 |
| -5 | `E2EE_ERR_AEAD_FAILURE` | Authentication failed, or the ciphertext is shorter than the tag |
| -6 | `E2EE_ERR_RNG_FAILURE` | The randomness source failed |
| -7 | `E2EE_ERR_PANIC` | A panic was caught at the boundary |
| -8 | `E2EE_ERR_ABI_MISMATCH` | Host and library disagree about the ABI version |
| -9 | `E2EE_ERR_LENGTH_OVERFLOW` | A length does not fit the address space |

`E2EE_ERR_AEAD_FAILURE` deliberately covers both "tag mismatch" and "ciphertext
shorter than the tag". Distinguishing them would tell an attacker how close a
forgery attempt was.

## Guarantees

1. **No secret in an error path.** No entry point logs, formats or returns key
   material, plaintext or ciphertext. Failures are status codes only.
2. **A failed `open` wipes the output buffer.** A partially written plaintext
   never survives a failed call.
3. **Keys and nonces are wiped after use.** The stack copies in
   `e2ee_core_aead_seal` and `e2ee_core_aead_open` are zeroed before returning.
4. **No panic crosses the boundary.** On native targets every entry point runs
   inside `catch_unwind` and reports `E2EE_ERR_PANIC`. On
   `wasm32-unknown-unknown` unwinding is unavailable, so the instance aborts,
   which is the loud failure the contract asks for.
5. **A nonce is never generated internally.** The caller supplies it, and the
   caller is responsible for never reusing a nonce with the same key.

## Randomness

`e2ee_core_random_fill(out, len)`:

* native: reads the operating system CSPRNG;
* `wasm32-unknown-unknown`: calls the imported host function
  `e2ee_host.e2ee_host_random_fill(out, len) -> i32`, which the Go WASM side
  provides from `crypto.getRandomValues`. It must write exactly `len` bytes and
  return 0, or return non-zero without writing anything.

  The import module name is `e2ee_host` (declared with
  `#[link(wasm_import_module = "e2ee_host")]`). A host that instantiates the
  module without that import fails loudly, which is the intended behaviour.

A wasm module instantiated without that import fails loudly instead of silently
producing predictable bytes. Neither path falls back to a weaker source: if the
host cannot supply randomness, the call fails and the caller must abort the
operation.

## Threading

The functions are reentrant and hold no global state, so the host may call them
from multiple goroutines. A single `seal`/`open` call must not be issued
concurrently on the same output buffer.

## Not in this crate

The key schedule, the ratchet, the group state and the session lifecycle are out
of scope here. They are decided by ADR 0002 (task T1.4) and implemented in
later phases.
