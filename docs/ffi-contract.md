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
| `e2ee_core_ed25519_*` | Output buffers are **caller-owned**; the library never allocates or frees them. A key lives inside the library until `e2ee_core_ed25519_key_release(handle)`. |
| `e2ee_core_wipe(ptr, len)` | Overwrites a caller-owned buffer with zeros. It allocates and frees nothing. |
| `e2ee_core_attachment_*` | Output buffers are **caller-owned**; the library never allocates or frees them. The attachment key is supplied and owned by the caller. |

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
| -10 | `E2EE_ERR_INVALID_HANDLE` | A key handle is unknown or was already released |
| -11 | `E2EE_ERR_INVALID_SEED_LEN` | A secret seed is not 32 bytes |
| -12 | `E2EE_ERR_INVALID_PUBLIC_KEY_LEN` | An Ed25519 public key is not 32 bytes |
| -13 | `E2EE_ERR_INVALID_SIGNATURE_LEN` | An Ed25519 signature is not 64 bytes |
| -14 | `E2EE_ERR_SIGNATURE_INVALID` | The signature does not verify, or the public key is not a usable curve point |
| -15 | `E2EE_ERR_REGISTRY_POISONED` | The key registry lock was poisoned by a previous panic |
| -16 | `E2EE_ERR_INVALID_FORMAT` | An attachment container is malformed: wrong magic, unsupported version, truncated structure, or a framing that does not add up |
| -17 | `E2EE_ERR_INVALID_CHUNK_SIZE` | A chunk size is outside the supported range |
| -18 | `E2EE_ERR_SIGNAL_INVALID_ADDRESS` | A Signal account id or device id is invalid |
| -19 | `E2EE_ERR_SIGNAL_INVALID_BUNDLE` | A Signal pre-key bundle is malformed or fails validation |
| -20 | `E2EE_ERR_SIGNAL_INVALID_MESSAGE` | A Signal message is malformed or has an unsupported kind |
| -21 | `E2EE_ERR_SIGNAL_SESSION_NOT_FOUND` | No usable Signal session exists for the remote address |
| -22 | `E2EE_ERR_SIGNAL_UNTRUSTED_IDENTITY` | The remote Signal identity is not trusted |
| -23 | `E2EE_ERR_SIGNAL_DECRYPTION_FAILED` | A Signal message could not be decrypted |
| -24 | `E2EE_ERR_SIGNAL_PROTOCOL_FAILURE` | Any other Signal protocol operation failed |
| -25 | `E2EE_ERR_SIGNAL_INVALID_TIMESTAMP` | A timestamp is negative or outside the representable range |

`E2EE_ERR_AEAD_FAILURE` deliberately covers both "tag mismatch" and "ciphertext
shorter than the tag". Distinguishing them would tell an attacker how close a
forgery attempt was.

## Ed25519 device identity keys (ADR 0004)

The crate owns the device identity cryptography of ADR 0004. Ed25519 itself is
`ed25519-dalek` (BSD-3-Clause); no signature, key derivation or hash is
implemented here.

Private material never crosses this boundary. A key is addressed by an opaque
handle, which is a positive integer that is never reused.

| Function | Meaning |
|---|---|
| `e2ee_core_ed25519_keygen(out_handle)` | Generates a key from the crate randomness source and writes its handle. |
| `e2ee_core_ed25519_key_from_seed(seed, seed_len, out_handle)` | Restores a key from a 32 byte secret seed. The seed is copied and is not retained. |
| `e2ee_core_ed25519_public_key(handle, out, out_cap, out_len)` | Writes the 32 byte public key. |
| `e2ee_core_ed25519_sign(handle, message, message_len, out, out_cap, out_len)` | Writes the 64 byte signature. |
| `e2ee_core_ed25519_export_seed(handle, out, out_cap, out_len)` | Writes the 32 byte secret seed. Secure storage adapter only. |
| `e2ee_core_ed25519_key_release(handle)` | Releases the key and zeroizes it. |
| `e2ee_core_ed25519_verify(public_key, public_key_len, message, message_len, signature, signature_len)` | Verifies a signature. |
| `e2ee_core_wipe(ptr, len)` | Overwrites a caller-owned buffer with zeros. |

### Handle rules

1. A handle starts at 1 and is never reused, so a released handle can never
   address a later key. Handles are integers rather than pointers on purpose: a
   stale pointer would be a use-after-free, while a stale handle is an ordinary
   `E2EE_ERR_INVALID_HANDLE`.
2. An unknown or already released handle returns `E2EE_ERR_INVALID_HANDLE` and
   never dereferences anything. A failed call writes nothing into the output
   buffer and reports `*out_len = 0`.
3. `public_key`, `sign` and `export_seed` take a read lock, so several
   callers may use one handle concurrently. `key_release` takes the write
   lock, removes the key and drops it, which zeroizes the secret.
4. The host owns the ordering: it must not release a handle while another call
   is using it. The registry cannot detect that race.
5. Releasing a key is the only way to destroy it. A host that leaks handles
   keeps private material alive in the library's memory.

### Seeds

`e2ee_core_ed25519_export_seed` is the only entry point that returns private
material. It exists for the secure storage adapter alone: the caller must hand
the bytes to protected storage and wipe its buffer with `e2ee_core_wipe`
before returning. No application layer may keep a seed, and no entry point
logs, formats or persists one.

### Verification

Verification uses `verify_strict`. A public key that is not a usable curve
point, a signature that does not verify and a signature made by another key are
all reported as `E2EE_ERR_SIGNATURE_INVALID`, so a forger learns nothing
about how far it got. Only the two length errors are distinguished, because
they describe the caller's own input rather than a verification result.

## Attachment container (AGENTS.md section 16)

The container is the STREAM chunked AEAD of `crate::attachment`, described in
`docs/attachment-format.md`. The key is supplied by the caller: the library
never derives or stores it, and it never appears in a status code or in an
output buffer other than the key buffer the caller asked for.

| Function | Meaning |
|---|---|
| `e2ee_core_attachment_key_generate(out, out_cap)` | Writes a fresh 32 byte key from the crate randomness source. |
| `e2ee_core_attachment_seal(key, key_len, aad, aad_len, plaintext, plaintext_len, chunk_size, out, out_cap, out_len)` | Seals a container into a caller-owned buffer. |
| `e2ee_core_attachment_open(key, key_len, aad, aad_len, ciphertext, ciphertext_len, out, out_cap, out_len)` | Opens a container into a caller-owned buffer. |

When `out_cap` is too small, both calls return `E2EE_ERR_BUFFER_TOO_SMALL` and
write the required length into `*out_len`, so a caller can size its buffer with
a first call. On every other failure `open` wipes `min(out_cap, required)`
bytes and reports `*out_len = 0`, so a partially decrypted attachment never
survives a failed call.

The container does not bind itself to a conversation, a sender or an attachment
id: that binding is the caller's job, passed as associated data. An empty AAD
is accepted and loses that binding.

## Signal 1:1 sessions (native only)

Native targets (`cfg(not(target_arch = "wasm32"))`) export a C ABI over
`crate::signal` and the pinned `libsignal-protocol`. Every key agreement,
ratchet, signature, encryption and decryption is performed by libsignal; this
crate only marshals arguments and validates the bundle blob. There is no
private identity key export and no persistence: device state lives in memory
and disappears on release. ABI version remains 1.

`SignalError` maps to the status codes as follows: `InvalidDeviceId` → -18;
`InvalidTimestamp` → -25; `InvalidIdentityKey`, `InvalidPreKeyBundle` and
`SignatureInvalid` → -19; `UntrustedIdentity` → -22; `SessionNotFound` → -21;
`InvalidMessage` → -20; `DecryptionFailed` → -23; `ProtocolFailure` → -24.
`DecryptionFailed` collapses MAC failure, replay and bad key material, so a
caller cannot distinguish them.

| Function | Meaning |
|---|---|
| `e2ee_core_signal_device_new(account, account_len, device_id, out_handle)` | Creates a device with a fresh identity key and a library-generated registration id. `device_id` must be `1..=127`; otherwise `E2EE_ERR_SIGNAL_INVALID_ADDRESS`. |
| `e2ee_core_signal_device_release(handle)` | Releases a handle and drops its device state under the registry write lock. Unknown or already released handles return `E2EE_ERR_INVALID_HANDLE`. |
| `e2ee_core_signal_identity_public_key(handle, out, out_cap, out_len)` | Writes the serialized public identity key. |
| `e2ee_core_signal_pre_key_bundle_generate(handle, now_ms, pre_key_id, signed_pre_key_id, kyber_pre_key_id, out, out_cap, out_len)` | Generates and stores pre-keys and writes the encoded public bundle blob. A too-small `out_cap` returns `E2EE_ERR_BUFFER_TOO_SMALL` and writes the required length into `*out_len`. |
| `e2ee_core_signal_session_initiate(handle, remote_account, remote_account_len, remote_device_id, bundle, bundle_len, now_ms)` | Initiates a session from a peer's bundle blob. The blob's `device_id` must equal `remote_device_id`, otherwise `E2EE_ERR_SIGNAL_INVALID_BUNDLE`. |
| `e2ee_core_signal_seal(handle, remote_account, remote_account_len, remote_device_id, plaintext, plaintext_len, now_ms, out, out_cap, out_len, out_kind)` | Encrypts `plaintext`. On success `*out_kind` is 1 for PreKey or 2 for Whisper. Too-small `out_cap` returns `E2EE_ERR_BUFFER_TOO_SMALL` and writes the required length into `*out_len` while clearing `*out_kind` to 0. |
| `e2ee_core_signal_open(handle, remote_account, remote_account_len, remote_device_id, kind, ciphertext, ciphertext_len, out, out_cap, out_len)` | Decrypts a message; `kind` must be 1 or 2, otherwise `E2EE_ERR_SIGNAL_INVALID_MESSAGE`. `out_cap` must be at least `ciphertext_len`; a smaller buffer returns `E2EE_ERR_BUFFER_TOO_SMALL` before decryption, with the buffer zeroed and `*out_len = 0`, without consuming any protocol state. Every other failure (except the null-pointer pre-check on `out`/`out_len`) wipes the whole `out_cap` buffer, sets `*out_len = 0` and returns a status code. |

### Handles and concurrency

A Signal device handle is a positive integer starting at 1 and never reused,
with the same rules as the Ed25519 handle registry: an unknown or released
handle returns `E2EE_ERR_INVALID_HANDLE`, and a poisoned registry lock returns
`E2EE_ERR_REGISTRY_POISONED`. Each device is held in its own `Mutex`, so calls
on one device are serialised while different devices may proceed concurrently.
The host must not release a handle while another call is using it.

### Registration id

`e2ee_core_signal_device_new` does not accept a registration id from the
caller. It generates one from `crate::rng` in the range `1..=16383` (non-zero
14-bit): libsignal's `InMemSignalProtocolStore::new` accepts any `u32` and
exposes no registration-id generator, while libsignal's `sealed_sender.rs`
states `VALID_REGISTRATION_ID_MASK = 0x3FFF` ("Valid registration IDs fit in
14 bits"). Two CSPRNG bytes are masked to 14 bits; a zero candidate is
rejected and resampled for at most 32 attempts, after which the call fails
with `E2EE_ERR_RNG_FAILURE`.

### Pre-key bundle blob encoding (version 1)

All integers are little-endian. Total size must not exceed 65536 bytes
(64 KiB).

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | `version` (must be 1) |
| 1 | 4 | `registration_id` (`u32`) |
| 5 | 1 | `device_id` (`u8`, `1..=127`) |
| 6 | 4 | `pre_key_id` (`u32`) |
| 10 | 4 | `signed_pre_key_id` (`u32`) |
| 14 | 4 | `kyber_pre_key_id` (`u32`) |
| 18 | ... | 6 length-prefixed fields: each `u32 len` followed by `len` bytes, in this fixed order: `identity_key`, `pre_key_public`, `signed_pre_key_public`, `signed_pre_key_signature`, `kyber_pre_key_public`, `kyber_pre_key_signature` |

The parser rejects version != 1, any field length that runs past its input or
overflows, inputs larger than 65536 bytes, a `device_id` outside `1..=127`,
and any trailing bytes. Every parse failure returns
`E2EE_ERR_SIGNAL_INVALID_BUNDLE`; a bundle whose signatures do not verify is
reported with the same code.

#### What the bundle signature covers

libsignal verifies exactly two signatures, both made by `identity_key`:

* the signature over `signed_pre_key_public`;
* the signature over `kyber_pre_key_public`.

No other field is covered by those signatures: the one-time pre-key public key
(`pre_key_public`), all id fields (`pre_key_id`, `signed_pre_key_id`,
`kyber_pre_key_id`), `registration_id` and `device_id` are not authenticated by
the bundle format. `identity_key` itself is the verification key, so its
authenticity depends on the caller's out-of-band identity verification (the
existing trust decision over the contact fingerprint), not on the bundle.

libsignal also does not cross-check `device_id` against the address it is
initiating with, so this crate compares the bundle's `device_id` with the
requested `remote_device_id` and rejects a mismatch with
`E2EE_ERR_SIGNAL_INVALID_BUNDLE`.

### PreKey outer version byte

The first byte of a `kind = 1` (PreKey) ciphertext is the message version byte,
currently `0x44`. libsignal's parser checks only the high nibble
(`value[0] >> 4` must be 3 or 4, upstream `protocol.rs:446`) and ignores the
low nibble; the outer PreKey wrapper has no MAC of its own. Flipping a bit of
the low nibble is therefore accepted and `open` returns the sender's original
plaintext: there is no forgery and no downgrade, but that low nibble is not
authenticated. Flipping a bit of the high nibble is rejected.

This crate deliberately does not reject a modified low nibble. The check would
have to hard-code a constant that belongs to libsignal, so a future libsignal
revision could make it reject legitimate messages, and the byte carries no
authentication or key-derivation meaning, so rejecting it buys no security.
`tests/signal_ffi.rs` pins the current behaviour so an upstream change cannot
pass unnoticed.

### Failure semantics

* A negative or unrepresentable `now_ms` returns
  `E2EE_ERR_SIGNAL_INVALID_TIMESTAMP`.
* `e2ee_core_signal_seal` and `e2ee_core_signal_pre_key_bundle_generate` are
  stateful: a sizing call with a too-small buffer has already generated keys
  or advanced the ratchet. For bundle generation the retry at the same ids
  replaces the stored records with the returned bundle; for `seal` the retry
  produces a fresh ciphertext that must be the one sent.
* `e2ee_core_signal_open` checks `out_cap < ciphertext_len` before any
  decryption and returns `E2EE_ERR_BUFFER_TOO_SMALL` with the output buffer
  zeroed and `*out_len = 0` without calling libsignal, so no ratchet, session or
  pre-key state is consumed and the same ciphertext can be retried with a
  larger buffer. A decrypted plaintext is never longer than its ciphertext, so
  `out_cap >= ciphertext_len` is always sufficient; the post-decryption length
  check remains only as a defensive guard. This capacity pre-check runs before
  the handle and `kind` validation, so a call that combines an unknown or
  released handle, or an invalid `kind`, with `out_cap < ciphertext_len`
  reports `E2EE_ERR_BUFFER_TOO_SMALL` rather than `E2EE_ERR_INVALID_HANDLE` or
  `E2EE_ERR_SIGNAL_INVALID_MESSAGE`.
* Otherwise `e2ee_core_signal_open` pre-wipes the entire output buffer and sets
  `*out_len = 0` before doing work, so every failure (including invalid kind,
  malformed ciphertext, failed authentication, the defensive post-decrypt
  capacity check, or a caught panic) leaves only zeros and reports no
  plaintext. The null-pointer pre-check (`out == NULL` or `out_len == NULL`)
  returns `E2EE_ERR_NULL_POINTER` before touching any buffer and is the only
  failure that does not wipe `out_cap`. Because `*out_len` is 0 on every
  failure, a too-small buffer cannot report a required length; the caller must
  provide at least `ciphertext_len` capacity.

## Guarantees

1. **No secret in an error path.** No entry point logs, formats or returns key
   material, plaintext or ciphertext. Failures are status codes only.
2. **A failed `open` wipes the output buffer.** A partially written plaintext
   never survives a failed call. The only exception is the
   `E2EE_ERR_NULL_POINTER` pre-check on a null `out` or `out_len`, which
   touches no buffer.
3. **Keys and nonces are wiped after use.** The stack copies in
   `e2ee_core_aead_seal` and `e2ee_core_aead_open` are zeroed before returning.
4. **No panic crosses the boundary.** On native targets with unwinding enabled
   (including test and debug builds) every entry point runs inside
   `catch_unwind` and reports `E2EE_ERR_PANIC`. `Cargo.toml` sets
   `[profile.release] panic = "abort"`, so in a release build a panic
   terminates the process instead of returning a status code. On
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

The library keeps process-wide state, so the C ABI is not globally reentrant:

* Ed25519 keys and Signal devices live in process-wide handle registries
  (`src/ed25519.rs`, `src/signal_handle.rs`) guarded by an `RwLock`.
* Different devices may be used concurrently. Calls on the same Signal device
  are serialised by that device's `Mutex`. Ed25519 `public_key`, `sign` and
  `export_seed` take a shared read lock while `key_release` takes the write
  lock.
* The caller must not release a handle while another thread is using it; the
  registry cannot detect that race.
* A single `seal`/`open` call must not be issued concurrently on the same
  output buffer.

## Not in this crate

The group state and the full session lifecycle are out of scope here. The
device identity keys of ADR 0004, the attachment container of AGENTS.md section
16 and the native-only Signal 1:1 session adapter described above are in scope.
The Signal adapter keeps in-memory stores only; persistence, private identity
key export, multi-device and group state remain later work.
