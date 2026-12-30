# Attachment container, format version 1

Implements the attachment requirement of AGENTS.md section 16: an attachment
is encrypted on the client before it is uploaded, under a fresh random key per
object, with a reviewed chunked AEAD that gives nonce uniqueness, integrity,
chunk ordering and length checking, and that resists truncation, replay and
substitution.

## Construction

The chunked AEAD is **STREAM**, the online authenticated encryption
construction of Hoang, Kreymer and Rogaway
(<https://eprint.iacr.org/2015/189.pdf>), as implemented by the RustCrypto
`aead` crate in `aead::stream` with `StreamBE32`. The AEAD is
`ChaCha20-Poly1305` from `chacha20poly1305`.

`src/attachment.rs` implements **no primitive, no mode and no key schedule**.
It defines the container framing around that reviewed implementation, the
argument validation and the failure behaviour the boundary needs.

## Layout

```text
offset  size  field
0       4     magic, "E2AT"
4       1     format version, currently 1
5       4     chunk size in bytes, u32 big endian
9       7     nonce prefix, random per attachment
16      ...   chunks, each one `ciphertext || tag(16)`
```

* The plaintext is split into chunks of `chunk_size` bytes.
* Every chunk except the last one is sealed as a non-final STREAM segment.
* The last chunk carries the remainder and is **always present, even when it
  is empty**. It is the only segment sealed with the STREAM last-block flag.
* A container therefore holds `plaintext_len / chunk_size + 1` chunks, and
  `sealed_len(plaintext_len, chunk_size) = 16 + plaintext_len + chunks * 16`.
* The 16 byte header is authenticated: it is prepended to the caller supplied
  associated data and passed as AAD to every segment.

`StreamBE32` uses a 32 bit big endian counter plus a one byte last-block flag,
so the per-segment nonce is 7 prefix bytes + 5 counter bytes = 12 bytes, which
is exactly the `ChaCha20-Poly1305` nonce length. That is why the prefix is 7
bytes and not 8 or 12.

## Limits

| Constant | Value |
|---|---|
| `ATTACHMENT_KEY_LEN` | 32 |
| `ATTACHMENT_TAG_LEN` | 16 |
| `ATTACHMENT_HEADER_LEN` | 16 |
| `ATTACHMENT_NONCE_PREFIX_LEN` | 7 |
| `ATTACHMENT_DEFAULT_CHUNK_SIZE` | 64 KiB |
| `ATTACHMENT_MIN_CHUNK_SIZE` | 1 |
| `ATTACHMENT_MAX_CHUNK_SIZE` | 1 MiB |
| `ATTACHMENT_MAX_CHUNKS` | `u32::MAX - 1` |

The STREAM counter is a `u32` whose maximum value is reserved, so a container
may hold at most `u32::MAX - 1` segments. `sealed_len` returns `None` rather
than a wrapped length when a container would exceed that.

## What the construction gives

* **Reordering, duplication and dropping** change the segment counter, so the
  tag of the affected chunk fails.
* **Truncation** fails: only the final segment carries the last-block flag, so
  a stream that lost its tail cannot be closed.
* **A segment sealed as non-final never verifies as the final one**, so a
  truncated stream cannot be turned into a shorter valid stream.
* **The key is random per attachment and the nonce prefix is random per
  attachment**, so nonces never repeat across objects.

## What it does not give

**The container does not bind itself to a conversation, a sender or an
attachment id.** That binding is the caller's job: pass it as associated data.
An empty AAD is accepted and loses that binding. The upload path is not wired
yet, so nothing currently calls this with an empty AAD; the requirement is
recorded in `docs/KNOWN_ISSUES.md`.

The container also does not carry the attachment key, the real file name or
the media metadata. AGENTS.md section 16 requires those to travel only inside
the end-to-end encrypted message body, which is task T3.2 / T3.3.

## API

| Function | Meaning |
|---|---|
| `generate_key()` | 32 random bytes from the crate randomness source. No weaker fallback: on `wasm32-unknown-unknown` the bytes come from the host import, and a failing source returns `RngFailure` with the buffer wiped. |
| `validate_chunk_size(n)` | Rejects a chunk size outside the supported range. |
| `parse_header(bytes)` | Parses and validates a header. Every problem, including an out-of-range chunk size, is reported as `InvalidFormat`. |
| `sealed_len(plaintext_len, chunk_size)` | Exact container length, or `None`. |
| `plaintext_len(container)` | Exact plaintext length of a well formed container, or `None`. |
| `Encryptor::new / header / update / finish` | Streaming encryption. The header is written by the first `update` or by `finish`, so a caller cannot forget it. `Drop` zeroizes the pending plaintext. |
| `Decryptor::new / update / finish` | Streaming decryption. A chunk is only decrypted once it is known not to be the last one, so at most one chunk is held back. |
| `seal(key, aad, plaintext, chunk_size)` | Whole-buffer encryption. |
| `open(key, aad, container)` | Whole-buffer decryption. The output is wiped when the call fails. |

## Failure behaviour

* A failed `Decryptor::update` or `Decryptor::finish` wipes the bytes that call
  appended to the output buffer, so a partially decrypted attachment never
  survives a failed call.
* A failed `open` wipes its whole output buffer.
* A received container never reports which header field was wrong.

## C ABI

| Function | Meaning |
|---|---|
| `e2ee_core_attachment_key_generate(out, out_cap)` | Writes a fresh 32 byte key. The caller owns it. |
| `e2ee_core_attachment_seal(key, key_len, aad, aad_len, plaintext, plaintext_len, chunk_size, out, out_cap, out_len)` | Seals a container into a caller-owned buffer. |
| `e2ee_core_attachment_open(key, key_len, aad, aad_len, ciphertext, ciphertext_len, out, out_cap, out_len)` | Opens a container into a caller-owned buffer. |

When `out_cap` is too small, both calls return `E2EE_ERR_BUFFER_TOO_SMALL` and
write the required length into `*out_len`, so a caller can size its buffer with
a first call. On any other failure `open` wipes `min(out_cap, required)` bytes
and reports `*out_len = 0`.

See `docs/ffi-contract.md` for the ownership, error and threading rules that
apply to the whole boundary.

## Tests

| File | Covers |
|---|---|
| `tests/attachment.rs` | Round trip at every chunk boundary, framing, truncation, reordering, duplication, header and body tampering, wrong key, wrong AAD, container uniqueness, chunk size validation, malformed headers, 1000 chunk counter. |
| `tests/attachment_vectors.rs` | Two pinned containers. A change that makes a container written by an earlier build fail to open fails here, which is a format break rather than a refactor. |
| `tests/attachment_abi.rs` | The C ABI: round trip, required-length reporting, output wiping on failure, null pointers, bad key length, bad chunk size. |
| `probes/attachment-wasm/verify.mjs` | The wasm32 artifact driven through the real C ABI in Node, plus the reverse direction through `examples/attachment_interop.rs`. |

`examples/attachment_vector.rs` regenerates the pinned containers; the key, the
associated data, the chunk size and the plaintext are fixed, so re-running it
shows whether the format is stable.
