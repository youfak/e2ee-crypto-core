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
| `e2ee_core_signal_state_export` / `e2ee_core_mls_state_export` | Output buffers are **caller-owned**; the library never allocates or frees them. The bytes hold private key material and every session or group secret, so the caller owns placing them in protected storage, must never log them and must never send them anywhere. |

`e2ee_core_null_handle()` is exported by `src/ffi.rs` but is not declared in
the Go binding header `pkg/crypto/capi.h` and is not called by the Go binding.
It returns a null pointer, is never dereferenced and carries no capability, so
it is not part of the surface the Go side depends on.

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
| -26 | `E2EE_ERR_SIGNAL_INVALID_STATE` | A persisted Signal state blob is malformed, of another version, or bound to another account or device |
| -27 | `E2EE_ERR_MLS_INVALID_IDENTITY` | An MLS device identity is empty or longer than the boundary limit |
| -28 | `E2EE_ERR_MLS_INVALID_GROUP_ID` | An MLS group id is empty or longer than the boundary limit |
| -29 | `E2EE_ERR_MLS_GROUP_NOT_FOUND` | No MLS group state exists for the given group id |
| -30 | `E2EE_ERR_MLS_GROUP_EXISTS` | MLS group state already exists for the given group id |
| -31 | `E2EE_ERR_MLS_INVALID_WELCOME` | An MLS Welcome could not be validated or matched to a KeyPackage held by this device |
| -32 | `E2EE_ERR_MLS_MEMBER_NOT_FOUND` | No MLS member with the given identity is in the group |
| -33 | `E2EE_ERR_MLS_INVALID_MESSAGE` | Incoming bytes are not a well-formed MLS message |
| -34 | `E2EE_ERR_MLS_MESSAGE_REJECTED` | An MLS message was rejected: failed authentication, wrong group, wrong epoch, forged or tampered ciphertext, or a replay |
| -35 | `E2EE_ERR_MLS_UNSUPPORTED_MESSAGE` | The MLS message kind is not handled by this boundary |
| -36 | `E2EE_ERR_MLS_PROTOCOL_FAILURE` | Any other MLS protocol operation failed, without detail |
| -37 | `E2EE_ERR_MLS_INVALID_STATE` | A persisted MLS device snapshot is malformed, of another version, or does not contain the state it claims to contain |
| -38 | `E2EE_ERR_MLS_LIMIT_EXCEEDED` | An MLS input or output exceeds a documented boundary limit |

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
crate only marshals arguments and validates the bundle blob. A device's
protocol state can be exported and restored (see *Persisted state* below); a
released handle drops the in-memory state. ABI version remains 1.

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
| `e2ee_core_signal_session_exists(handle, remote_account, remote_account_len, remote_device_id, out_exists)` | Reports whether a usable session with the remote address already exists. The query only reads the session store: it never initiates a session, never archives one and never advances a ratchet, so a caller may ask before deciding whether a pre-key bundle is needed. `*out_exists` is set to 0 before any work, so every failure leaves 0. |
| `e2ee_core_signal_bundle_identity(bundle, bundle_len, out, out_cap, out_len, out_device_id)` | Decodes a bundle blob exactly as session initiation does and writes the identity public key it carries and its `device_id`, so a caller can bind the bundled identity to an authenticated directory entry before spending key material. A malformed blob returns `E2EE_ERR_SIGNAL_INVALID_BUNDLE`. A too-small `out_cap` returns `E2EE_ERR_BUFFER_TOO_SMALL` **without** reporting a required length. On every failure nothing is written and both outputs are 0. |
| `e2ee_core_signal_device_create_from_state(account, account_len, device_id, state, state_len, out_handle)` | Recreates a device from a blob produced by `e2ee_core_signal_state_export`. `device_id` must be `1..=127`, otherwise `E2EE_ERR_SIGNAL_INVALID_ADDRESS`. A refused blob returns `E2EE_ERR_SIGNAL_INVALID_STATE` and creates no device. |
| `e2ee_core_signal_state_export(handle, out, out_cap, out_len)` | Encodes the whole protocol state into a caller-owned buffer. Pure read; see *Persisted state*. |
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

### Persisted state

`e2ee_core_signal_state_export` and `e2ee_core_signal_device_create_from_state`
make a device survive a restart. The blob is versioned (`STATE_VERSION` = 1) and
carries the identity key pair, the registration id, every session record, every
pre-key, signed pre-key and Kyber pre-key record, the known peer identities and
the Kyber base-key replay gate. It is bound to the account id and the device id
it was produced for. `STATE_MAX_LEN` is 16 MiB and is enforced on both encode and
decode. The encoding is a plain container: it is not authenticated and not
encrypted, so the caller must place it in protected storage.

The stores behind it are the persistent implementations in
`crate::signal_store` of libsignal's `IdentityKeyStore`, `SessionStore`,
`PreKeyStore`, `SignedPreKeyStore` and `KyberPreKeyStore`. They keep the
behaviour of libsignal's reference stores, including trust-on-first-use in
`is_trusted_identity` and the base-key replay gate in
`mark_kyber_pre_key_used`; nothing is relaxed.

Exporting is a pure read: no ratchet, session or pre-key state is consumed, so a
call that reports `E2EE_ERR_BUFFER_TOO_SMALL` may be retried with a larger buffer
and produces the same bytes; on that failure `*out_len` receives the required
length, nothing is written and the caller's buffer is wiped. A blob bound to
another account or device, of another version, truncated, carrying trailing
bytes, oversized, or holding a record libsignal rejects returns
`E2EE_ERR_SIGNAL_INVALID_STATE` and no device is created.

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

## MLS groups (RFC 9420, native only)

Native targets (`cfg(not(target_arch = "wasm32"))`) also export a C ABI over
`crate::mls` and `crate::mls_handle`, built on the pinned OpenMLS 0.10.0 with
its `RustCrypto` provider. Every KeyPackage, TreeKEM operation, HPKE, AEAD,
key-schedule step, signature and randomness call is performed by OpenMLS; this
crate validates lengths, owns the handle registry and marshals arguments. No
MLS, tree or cryptographic algorithm is implemented here. There is no wasm32
MLS path and none is verified. ABI version remains 1.

The ciphersuite is fixed to
`MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519`; it is never negotiated
per message and never downgraded. Past-epoch message secrets are disabled
(`max_past_epochs = 0`, set both when a group is created and when a group is
joined), so a message from an older epoch is rejected instead of decrypted. No
exporter or group secret is exposed, and no error or `Debug` output carries
plaintext, group secrets, leaf keys or exporter secrets.

`MlsError` maps one to one: `InvalidIdentity` → -27; `InvalidGroupId` → -28;
`GroupNotFound` → -29; `GroupAlreadyExists` → -30; `InvalidWelcome` → -31;
`MemberNotFound` → -32; `MalformedMessage` → -33; `MessageRejected` → -34;
`UnsupportedMessage` → -35; `ProtocolFailure` → -36; `InvalidState` → -37.
`E2EE_ERR_MLS_LIMIT_EXCEEDED` (-38) is raised by the boundary itself when an
input exceeds a documented limit. No arm carries detail beyond the variant, so
a status code never leaks key material, plaintext, ciphertext or protocol
internals.

### Boundary limits

| Limit | Value |
|---|---|
| Application plaintext (`MLS_MAX_PLAINTEXT_LEN`) | 1 MiB |
| Control message output capacity (`MLS_MAX_CONTROL_LEN`) | 4 MiB |
| Group id (`MLS_MAX_GROUP_ID_LEN`) | 1024 bytes |
| Device identity (`MLS_MAX_IDENTITY_LEN`) | 1024 bytes |

`e2ee_core_mls_limits` reports all four, so a host does not hard-code them.

### Functions

| Function | Meaning |
|---|---|
| `e2ee_core_mls_limits(out_max_plaintext, out_max_control, out_max_group_id, out_max_identity)` | Writes the four boundary limits above. |
| `e2ee_core_mls_device_new(identity, identity_len, out_handle)` | Creates a device with a fresh MLS signature key. An empty identity or one longer than the limit returns `E2EE_ERR_MLS_INVALID_IDENTITY`. |
| `e2ee_core_mls_device_create_from_state(state, state_len, out_handle)` | Rebuilds a device from a snapshot produced by `e2ee_core_mls_state_export`. See *Snapshots*. |
| `e2ee_core_mls_device_release(handle)` | Releases a handle and drops the device under the registry write lock. Unknown or already released handles return `E2EE_ERR_INVALID_HANDLE`. |
| `e2ee_core_mls_state_export(handle, out, out_cap, out_len)` | Encodes the whole device state into a caller-owned buffer. Pure read; see *Snapshots*. |
| `e2ee_core_mls_signature_public_key(handle, out, out_cap, out_len)` | Writes the MLS signature public key. A too-small buffer returns `E2EE_ERR_BUFFER_TOO_SMALL` without reporting a required length. |
| `e2ee_core_mls_key_package_generate(handle, out, out_cap, out_len)` | Generates a fresh KeyPackage and stores its private init key. Stateful: see *Capacity contract*. |
| `e2ee_core_mls_key_package_identity(key_package, key_package_len, out_identity, out_identity_cap, out_identity_len, out_signature_key, out_signature_key_cap, out_signature_key_len)` | Writes the identity and the signature public key an **unvalidated** KeyPackage claims, so a caller can bind a KeyPackage to an authenticated directory entry before spending key material on it. Nothing is verified. A too-small buffer returns `E2EE_ERR_BUFFER_TOO_SMALL` without reporting a required length. |
| `e2ee_core_mls_group_create(handle, group_id, group_id_len)` | Creates a group with this device as the only member, at epoch 0. A group id already held returns `E2EE_ERR_MLS_GROUP_EXISTS`. |
| `e2ee_core_mls_group_join(handle, welcome, welcome_len, out, out_cap, out_len)` | Joins a group from a Welcome and writes the group id it carries. The Welcome is validated and matched against a KeyPackage held by this device; a Welcome for another device returns `E2EE_ERR_MLS_INVALID_WELCOME`, and a group already held returns `E2EE_ERR_MLS_GROUP_EXISTS`. |
| `e2ee_core_mls_add_member(handle, group_id, group_id_len, key_package, key_package_len, out_commit, out_commit_cap, out_commit_len, out_welcome, out_welcome_cap, out_welcome_len)` | Adds a member from its KeyPackage, commits and merges the commit, and writes the Commit and the Welcome. |
| `e2ee_core_mls_remove_member(handle, group_id, group_id_len, identity, identity_len, out_commit, out_commit_cap, out_commit_len)` | Removes the member with the given identity and writes the Commit. An unknown identity returns `E2EE_ERR_MLS_MEMBER_NOT_FOUND`. |
| `e2ee_core_mls_seal(handle, group_id, group_id_len, plaintext, plaintext_len, out, out_cap, out_len)` | Encrypts `plaintext` in the group's current epoch. A plaintext longer than the limit returns `E2EE_ERR_MLS_LIMIT_EXCEEDED` before any state is touched. Stateful: see *Capacity contract*. |
| `e2ee_core_mls_receive(handle, group_id, group_id_len, message, message_len, out_kind, out_epoch, out, out_cap, out_len)` | Verifies and processes an incoming message. See *Receive*. |
| `e2ee_core_mls_epoch(handle, group_id, group_id_len, out_epoch)` | Writes the current epoch of the local group state. |
| `e2ee_core_mls_member_count(handle, group_id, group_id_len, out_count)` | Writes the number of members currently in the group. |
| `e2ee_core_mls_member_identities(handle, group_id, group_id_len, out, out_cap, out_len)` | Writes the credential identities of the current members, sorted. See *List encodings*. |
| `e2ee_core_mls_group_ids(handle, out, out_cap, out_len)` | Writes the ids of the groups this device holds state for, sorted. See *List encodings*. |

### Capacity contract

An operation that cannot be repeated must not be attempted with a buffer that
is too small, so those calls check capacity before touching any state:

* `e2ee_core_mls_group_join` requires `out_cap >= MLS_MAX_GROUP_ID_LEN`;
* `e2ee_core_mls_add_member` requires both outputs `>= MLS_MAX_CONTROL_LEN`;
* `e2ee_core_mls_remove_member` requires `out_cap >= MLS_MAX_CONTROL_LEN`;
* `e2ee_core_mls_receive` requires `out_cap >= MLS_MAX_PLAINTEXT_LEN`.

On `E2EE_ERR_BUFFER_TOO_SMALL` these calls write the required capacity into the
length outputs and consume no protocol state, so the same input may be retried
with a larger buffer. The pure reads `e2ee_core_mls_state_export`,
`e2ee_core_mls_member_identities` and `e2ee_core_mls_group_ids` behave the same
way and produce the same bytes on retry.

Two calls are stateful instead. `e2ee_core_mls_seal` has already advanced the
sender state when it reports `E2EE_ERR_BUFFER_TOO_SMALL`, and
`e2ee_core_mls_key_package_generate` has already stored the private init key of
a new KeyPackage. A retry produces a *fresh* ciphertext or a *fresh* KeyPackage,
so the caller must send or publish the one it actually received.

`e2ee_core_mls_signature_public_key` and `e2ee_core_mls_key_package_identity`
return `E2EE_ERR_BUFFER_TOO_SMALL` without reporting a required length, so a
caller must size those buffers generously or read the lengths from a preceding
export.

### Receive

On success `*out_kind` is `1` for an application message, with the plaintext
written into `out` and its length in `*out_len`, or `2` for a Commit that was
verified, applied and merged, with the new epoch in `*out_epoch` and
`*out_len = 0`. The output buffer is wiped up front, so every failure —
including a panic caught at the boundary — leaves only zeros and reports
`*out_len = 0`, `*out_kind = 0` and `*out_epoch = 0`.

Bytes that are not a well-formed MLS message return
`E2EE_ERR_MLS_INVALID_MESSAGE`. Tampered, replayed, wrong-group, wrong-epoch or
non-member ciphertext returns `E2EE_ERR_MLS_MESSAGE_REJECTED` and never yields
plaintext. A proposal, an external-join proposal, an own pending commit and an
own private message return `E2EE_ERR_MLS_UNSUPPORTED_MESSAGE`; a failure while
merging an otherwise valid commit returns `E2EE_ERR_MLS_PROTOCOL_FAILURE`.
Receiving consumes the message key and cannot be repeated.

### Snapshots

`e2ee_core_mls_state_export` writes an opaque, versioned blob: a four byte magic
`E2ML`, a `u16` version (currently 1) and a deterministic, sorted encoding of
the provider storage, capped at 64 MiB. An unchanged state produces unchanged
bytes, so a host may compare or deduplicate snapshots. The blob contains the
device identity, the MLS signature key pair, every group's state and the
private key material needed to join a Welcome produced from a KeyPackage this
device generated earlier. It never contains application plaintext.

A snapshot carries no integrity protection of its own, so the host must store
it inside the encrypted, authenticated state store. Restoring an older snapshot
yields a stale device that can no longer read newer epochs; detecting that
rollback is the host's job, and this crate only refuses to half-apply a bad
snapshot. Import is all-or-nothing: a malformed, truncated, padded or
foreign-version snapshot, one with duplicate fields, one that does not contain
the signature key it names, and one listing a group that fails to load or does
not contain this device as a member all return `E2EE_ERR_MLS_INVALID_STATE` and
create no device. Exporting is a pure read, so a call that reports
`E2EE_ERR_BUFFER_TOO_SMALL` writes the required length into `*out_len`, wipes
the caller's buffer and may be retried for the same bytes.

### List encodings

`e2ee_core_mls_member_identities` and `e2ee_core_mls_group_ids` use the same
encoding: a big-endian `u32` count, then for every item a big-endian `u32`
length followed by that many bytes. Identities are sorted and group ids are
sorted. Both are pure reads and carry membership metadata every member already
sees; neither exposes key material, a group secret or an exporter secret.

### Handles

An MLS device handle is a positive integer starting at 1 and never reused, with
the same rules as the Ed25519 and Signal registries: an unknown or released
handle returns `E2EE_ERR_INVALID_HANDLE`, and a poisoned lock returns
`E2EE_ERR_REGISTRY_POISONED`. The host must not release a handle while another
call is using it; the registry cannot detect that race.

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
* MLS devices live in a second process-wide registry (`src/mls_handle.rs`: a
  `OnceLock<Registry>` holding an `RwLock` of per-device `Mutex`es). Every MLS
  call takes the device's `Mutex`, so operations on one device are serialised
  while different devices proceed independently. A poisoned registry or device
  lock returns `E2EE_ERR_REGISTRY_POISONED`.
* Different devices may be used concurrently. Calls on the same Signal device
  are serialised by that device's `Mutex`. Ed25519 `public_key`, `sign` and
  `export_seed` take a shared read lock while `key_release` takes the write
  lock.
* The caller must not release a handle while another thread is using it; the
  registry cannot detect that race.
* A single `seal`/`open` call must not be issued concurrently on the same
  output buffer.

## Not in this crate

In scope: the device identity keys of ADR 0004, the attachment container of
AGENTS.md section 16, the native-only Signal 1:1 session adapter and the
native-only MLS group adapter described above.

Out of scope here: the OpenIM group mapping, the MLS provider integration in the
SDK, any wasm32 MLS path, exporter or group secrets, and any protocol-level
scheduling of Commits (concurrency arbitration, offline compensation, restart
recovery). The Signal and MLS state blobs are opaque containers: this crate
neither encrypts nor authenticates them and does not detect a snapshot rollback,
so the host must place them in protected storage and must itself detect a stale
restore. The MLS slice is not production security accepted: the third-party
audit of OpenMLS does not cover the crypto or storage provider.
