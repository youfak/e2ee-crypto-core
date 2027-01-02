//! The C ABI surface.
//!
//! Every function here is `extern "C"` and `#[no_mangle]`, so the same symbol
//! set is exported by the native static library and by the wasm32 module.
//!
//! # Ownership
//!
//! No function allocates memory that the caller has to free, with one
//! exception: [`e2ee_core_alloc`] hands out a buffer that the caller releases
//! with [`e2ee_core_dealloc`], passing the same length. Output buffers for the
//! AEAD calls are always caller-owned, which keeps the boundary free of
//! cross-allocator frees.
//!
//! # Panics
//!
//! A panic must never unwind into Go or into a wasm host. On native targets
//! with unwinding enabled, every entry point wraps its Rust logic and reports
//! [`E2EE_ERR_PANIC`]. `[profile.release]` sets `panic = "abort"`, so in a
//! release build a panic terminates the process instead of returning a status
//! code; on `wasm32-unknown-unknown` unwinding is unavailable and a panic
//! aborts the instance.
//!
//! # Secrets
//!
//! No entry point logs, formats or returns key material, plaintext or
//! ciphertext. Failures are reported as status codes only.

use core::ffi::c_void;
use core::slice;

use crate::aead::{self, AEAD_KEY_LEN, AEAD_NONCE_LEN, AEAD_TAG_LEN};
use crate::attachment;
#[cfg(not(target_arch = "wasm32"))]
use crate::attachment_stream;
use crate::ed25519;
use crate::error::{Error, E2EE_ERR_BUFFER_TOO_SMALL, E2EE_ERR_NULL_POINTER, E2EE_ERR_OK};
// Only the native guard can report a caught panic; on wasm32-unknown-unknown
// unwinding is unavailable and a panic aborts the instance instead.
#[cfg(not(target_arch = "wasm32"))]
use crate::error::E2EE_ERR_PANIC;
#[cfg(not(target_arch = "wasm32"))]
use crate::mls_handle;
use crate::rng;
#[cfg(not(target_arch = "wasm32"))]
use crate::signal::SignalMessageKind;
#[cfg(not(target_arch = "wasm32"))]
use crate::signal_handle;

/// Returns the ABI version the library was built with.
///
/// The host must compare this with the version it was compiled against and
/// refuse to use the library on a mismatch.
#[no_mangle]
pub extern "C" fn e2ee_core_abi_version() -> u32 {
    crate::ABI_VERSION
}

/// Writes the crate version, without a trailing NUL, into `out`.
///
/// Returns the number of bytes written, or a negative status code.
///
/// # Safety
///
/// `out` must be non-null and point to at least `out_cap` writable bytes.
/// The function writes at most `out_cap` bytes and never writes past it.
#[no_mangle]
pub unsafe extern "C" fn e2ee_core_version(out: *mut u8, out_cap: usize) -> i32 {
    if out.is_null() {
        return E2EE_ERR_NULL_POINTER;
    }
    let bytes = crate::VERSION.as_bytes();
    if out_cap < bytes.len() {
        return E2EE_ERR_BUFFER_TOO_SMALL;
    }
    // SAFETY: `out` is non-null and at least `out_cap` bytes long, and
    // `bytes.len() <= out_cap`.
    unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len()) };
    bytes.len() as i32
}

/// Allocates `len` bytes for the caller.
///
/// The caller releases the buffer with [`e2ee_core_dealloc`] and the same
/// `len`. A zero length returns a dangling, non-null pointer so that a caller
/// can pass it straight back to `dealloc` without a special case.
#[no_mangle]
pub extern "C" fn e2ee_core_alloc(len: usize) -> *mut u8 {
    if len == 0 {
        return core::ptr::NonNull::<u8>::dangling().as_ptr();
    }
    let mut buf = Vec::<u8>::with_capacity(len);
    let ptr = buf.as_mut_ptr();
    core::mem::forget(buf);
    ptr
}

/// Releases a buffer obtained from [`e2ee_core_alloc`].
///
/// # Safety
///
/// `ptr` must come from [`e2ee_core_alloc`] and `len` must be the length that
/// was requested.
#[no_mangle]
pub unsafe extern "C" fn e2ee_core_dealloc(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    drop(Vec::from_raw_parts(ptr, 0, len));
}

/// Runs `f` and converts a panic into [`E2EE_ERR_PANIC`].
///
/// On `wasm32-unknown-unknown` unwinding is not available, so the closure runs
/// directly there; a panic aborts the instance, which is the loud failure the
/// boundary contract asks for.
#[cfg(not(target_arch = "wasm32"))]
fn guard<F: FnOnce() -> Result<(), Error>>(f: F) -> i32 {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(Ok(())) => E2EE_ERR_OK,
        Ok(Err(e)) => e.code(),
        Err(_) => E2EE_ERR_PANIC,
    }
}

#[cfg(target_arch = "wasm32")]
fn guard<F: FnOnce() -> Result<(), Error>>(f: F) -> i32 {
    match f() {
        Ok(()) => E2EE_ERR_OK,
        Err(e) => e.code(),
    }
}

/// Reads a byte slice from a raw pointer, allowing a null pointer for length 0.
///
/// # Safety
///
/// When `len > 0`, `ptr` must point to `len` readable bytes.
unsafe fn borrow<'a>(ptr: *const u8, len: usize) -> Result<&'a [u8], Error> {
    if len == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() {
        return Err(Error::NullPointer);
    }
    Ok(slice::from_raw_parts(ptr, len))
}

/// Encrypts into a caller-owned buffer.
///
/// `out` must have room for `plaintext_len + 16` bytes. On success `*out_len`
/// receives the number of bytes written.
///
/// # Safety
///
/// Every non-null pointer must point to the stated number of readable (input)
/// or writable (output) bytes, and `out_len` must be a valid writable pointer.
#[no_mangle]
pub unsafe extern "C" fn e2ee_core_aead_seal(
    key: *const u8,
    key_len: usize,
    nonce: *const u8,
    nonce_len: usize,
    aad: *const u8,
    aad_len: usize,
    plaintext: *const u8,
    plaintext_len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if out.is_null() || out_len.is_null() {
        return E2EE_ERR_NULL_POINTER;
    }
    guard(|| {
        if key_len != AEAD_KEY_LEN {
            return Err(Error::InvalidKeyLen(key_len));
        }
        if nonce_len != AEAD_NONCE_LEN {
            return Err(Error::InvalidNonceLen(nonce_len));
        }
        let key = borrow(key, key_len)?;
        let nonce = borrow(nonce, nonce_len)?;
        let aad = borrow(aad, aad_len)?;
        let plaintext = borrow(plaintext, plaintext_len)?;

        let required = plaintext
            .len()
            .checked_add(AEAD_TAG_LEN)
            .ok_or(Error::LengthOverflow)?;
        if out_cap < required {
            return Err(Error::BufferTooSmall);
        }

        let mut key_arr = [0u8; AEAD_KEY_LEN];
        key_arr.copy_from_slice(key);
        let mut nonce_arr = [0u8; AEAD_NONCE_LEN];
        nonce_arr.copy_from_slice(nonce);

        let ciphertext = aead::seal(&key_arr, &nonce_arr, aad, plaintext);
        aead::wipe(&mut key_arr);
        aead::wipe(&mut nonce_arr);
        let ciphertext = ciphertext?;

        core::ptr::copy_nonoverlapping(ciphertext.as_ptr(), out, ciphertext.len());
        *out_len = ciphertext.len();
        Ok(())
    })
}

/// Decrypts from a caller-owned buffer.
///
/// `out` must have room for `ciphertext_len - 16` bytes. On success `*out_len`
/// receives the number of bytes written. On failure `out` is wiped, so a
/// partially written plaintext never survives a failed call.
///
/// # Safety
///
/// Every non-null pointer must point to the stated number of readable (input)
/// or writable (output) bytes, and `out_len` must be a valid writable pointer.
#[no_mangle]
pub unsafe extern "C" fn e2ee_core_aead_open(
    key: *const u8,
    key_len: usize,
    nonce: *const u8,
    nonce_len: usize,
    aad: *const u8,
    aad_len: usize,
    ciphertext: *const u8,
    ciphertext_len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if out.is_null() || out_len.is_null() {
        return E2EE_ERR_NULL_POINTER;
    }
    guard(|| {
        if key_len != AEAD_KEY_LEN {
            return Err(Error::InvalidKeyLen(key_len));
        }
        if nonce_len != AEAD_NONCE_LEN {
            return Err(Error::InvalidNonceLen(nonce_len));
        }
        let key = borrow(key, key_len)?;
        let nonce = borrow(nonce, nonce_len)?;
        let aad = borrow(aad, aad_len)?;
        let ciphertext = borrow(ciphertext, ciphertext_len)?;

        if ciphertext.len() < AEAD_TAG_LEN {
            return Err(Error::AeadFailure);
        }
        let required = ciphertext.len() - AEAD_TAG_LEN;
        if out_cap < required {
            return Err(Error::BufferTooSmall);
        }

        let mut key_arr = [0u8; AEAD_KEY_LEN];
        key_arr.copy_from_slice(key);
        let mut nonce_arr = [0u8; AEAD_NONCE_LEN];
        nonce_arr.copy_from_slice(nonce);

        let result = aead::open(&key_arr, &nonce_arr, aad, ciphertext);
        aead::wipe(&mut key_arr);
        aead::wipe(&mut nonce_arr);

        match result {
            Ok(plaintext) => {
                core::ptr::copy_nonoverlapping(plaintext.as_ptr(), out, plaintext.len());
                *out_len = plaintext.len();
                Ok(())
            }
            Err(e) => {
                let wipe_len = core::cmp::min(out_cap, required);
                aead::wipe(slice::from_raw_parts_mut(out, wipe_len));
                *out_len = 0;
                Err(e)
            }
        }
    })
}

/// Fills `out` with `out_len` cryptographically secure random bytes.
///
/// On `wasm32-unknown-unknown` the bytes come from the imported host function
/// declared in [`crate::rng`].
///
/// # Safety
///
/// `out` must point to `out_len` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn e2ee_core_random_fill(out: *mut u8, out_len: usize) -> i32 {
    if out.is_null() {
        return E2EE_ERR_NULL_POINTER;
    }
    guard(|| {
        if out_len == 0 {
            return Ok(());
        }
        rng::fill(slice::from_raw_parts_mut(out, out_len))
    })
}

/// Opaque handle placeholder kept so the ABI can grow without renumbering.
///
/// The pointer is never dereferenced; it exists only so that callers can
/// detect a null handle before the session layer (T1.4) is added.
#[no_mangle]
pub extern "C" fn e2ee_core_null_handle() -> *mut c_void {
    core::ptr::null_mut()
}

// ---------------------------------------------------------------------------
// Ed25519 device identity keys (ADR 0004).
//
// Private material never crosses this boundary. A key is addressed by an
// opaque handle: a positive integer that is never reused, so a released handle
// can never address a later key. The only way to obtain the secret seed is
// `e2ee_core_ed25519_export_seed`, which exists for the secure storage adapter
// alone; the caller must place the bytes into protected storage and wipe its
// buffer with `e2ee_core_wipe` immediately.
//
// Handles are integers rather than pointers on purpose: a stale pointer would
// be a use-after-free, while a stale handle is an ordinary error
// (`E2EE_ERR_INVALID_HANDLE`).
// ---------------------------------------------------------------------------

/// Generates a new Ed25519 key and writes its handle into `out_handle`.
///
/// The key is generated from the crate randomness source: the operating system
/// CSPRNG on native targets and the host import on
/// `wasm32-unknown-unknown`. There is no weaker fallback.
///
/// # Safety
///
/// `out_handle` must be a valid writable pointer.
#[no_mangle]
pub unsafe extern "C" fn e2ee_core_ed25519_keygen(out_handle: *mut u64) -> i32 {
    if out_handle.is_null() {
        return E2EE_ERR_NULL_POINTER;
    }
    guard(|| {
        let handle = ed25519::generate()?;
        *out_handle = handle;
        Ok(())
    })
}

/// Restores a key from a 32 byte secret seed and writes its handle into
/// `out_handle`.
///
/// The seed is copied into the key and is not retained by the library.
///
/// # Safety
///
/// `seed` must point to `seed_len` readable bytes and `out_handle` must be a
/// valid writable pointer.
#[no_mangle]
pub unsafe extern "C" fn e2ee_core_ed25519_key_from_seed(
    seed: *const u8,
    seed_len: usize,
    out_handle: *mut u64,
) -> i32 {
    if out_handle.is_null() {
        return E2EE_ERR_NULL_POINTER;
    }
    guard(|| {
        let seed = borrow(seed, seed_len)?;
        let handle = ed25519::from_seed(seed)?;
        *out_handle = handle;
        Ok(())
    })
}

/// Writes the public key of `handle` into `out`.
///
/// On success `*out_len` receives 32. Nothing is written on failure.
///
/// # Safety
///
/// `out` must point to `out_cap` writable bytes and `out_len` must be a valid
/// writable pointer.
#[no_mangle]
pub unsafe extern "C" fn e2ee_core_ed25519_public_key(
    handle: u64,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if out.is_null() || out_len.is_null() {
        return E2EE_ERR_NULL_POINTER;
    }
    guard(|| {
        *out_len = 0;
        let written = ed25519::public_key(handle, slice::from_raw_parts_mut(out, out_cap))?;
        *out_len = written;
        Ok(())
    })
}

/// Signs `message` with `handle` and writes the signature into `out`.
///
/// On success `*out_len` receives 64. Nothing is written on failure.
///
/// # Safety
///
/// `message` must point to `message_len` readable bytes, `out` must point to
/// `out_cap` writable bytes and `out_len` must be a valid writable pointer.
#[no_mangle]
pub unsafe extern "C" fn e2ee_core_ed25519_sign(
    handle: u64,
    message: *const u8,
    message_len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if out.is_null() || out_len.is_null() {
        return E2EE_ERR_NULL_POINTER;
    }
    guard(|| {
        *out_len = 0;
        let message = borrow(message, message_len)?;
        let written = ed25519::sign(handle, message, slice::from_raw_parts_mut(out, out_cap))?;
        *out_len = written;
        Ok(())
    })
}

/// Writes the secret seed of `handle` into `out`.
///
/// This is the only entry point that returns private material. It exists for
/// the secure storage adapter alone: the caller must hand the bytes to
/// protected storage and wipe its buffer with `e2ee_core_wipe` before
/// returning. No application layer may keep them.
///
/// # Safety
///
/// `out` must point to `out_cap` writable bytes and `out_len` must be a valid
/// writable pointer.
#[no_mangle]
pub unsafe extern "C" fn e2ee_core_ed25519_export_seed(
    handle: u64,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if out.is_null() || out_len.is_null() {
        return E2EE_ERR_NULL_POINTER;
    }
    guard(|| {
        *out_len = 0;
        let written = ed25519::export_seed(handle, slice::from_raw_parts_mut(out, out_cap))?;
        *out_len = written;
        Ok(())
    })
}

/// Releases `handle` and zeroizes the key.
///
/// An unknown or already released handle returns
/// `E2EE_ERR_INVALID_HANDLE`; nothing is dereferenced. The host owns the
/// ordering: it must not release a handle while another call is using it.
#[no_mangle]
pub extern "C" fn e2ee_core_ed25519_key_release(handle: u64) -> i32 {
    guard(|| ed25519::release(handle))
}

/// Verifies an Ed25519 signature.
///
/// A malformed public key length, a malformed signature length and a signature
/// that does not verify are reported as distinct codes for the length errors
/// and as `E2EE_ERR_SIGNATURE_INVALID` for every verification failure. A
/// public key that is not a valid curve point is reported as
/// `E2EE_ERR_SIGNATURE_INVALID` as well, so a forger learns nothing about how
/// far it got.
///
/// # Safety
///
/// Every non-null pointer must point to the stated number of readable bytes.
#[no_mangle]
pub unsafe extern "C" fn e2ee_core_ed25519_verify(
    public_key: *const u8,
    public_key_len: usize,
    message: *const u8,
    message_len: usize,
    signature: *const u8,
    signature_len: usize,
) -> i32 {
    guard(|| {
        let public_key = borrow(public_key, public_key_len)?;
        let message = borrow(message, message_len)?;
        let signature = borrow(signature, signature_len)?;
        ed25519::verify(public_key, message, signature)
    })
}

/// Overwrites a caller-owned buffer with zeros.
///
/// The write is the same `zeroize` write used for key material, so the
/// compiler may not elide it. It is meant for buffers that held a seed or a
/// plaintext and must not survive the call. A null pointer or a zero length is
/// ignored, exactly like `e2ee_core_dealloc`.
///
/// # Safety
///
/// `ptr` must point to `len` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn e2ee_core_wipe(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    ed25519::wipe(slice::from_raw_parts_mut(ptr, len));
}

// ---------------------------------------------------------------------------
// Attachment container (AGENTS.md section 16).
//
// The container is the STREAM chunked AEAD of `crate::attachment`. The key is
// supplied by the caller: the library never derives or stores it, and it never
// appears in a status code or in an output buffer other than the key buffer the
// caller asked for.
// ---------------------------------------------------------------------------

/// Generates a fresh attachment key and writes it into `out`.
///
/// `out_cap` must be at least 32. The caller owns the key: it must keep it out
/// of the object storage, hand it to the recipient inside the end-to-end
/// encrypted message body and wipe its buffer with `e2ee_core_wipe`.
///
/// # Safety
///
/// `out` must point to `out_cap` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn e2ee_core_attachment_key_generate(out: *mut u8, out_cap: usize) -> i32 {
    if out.is_null() {
        return E2EE_ERR_NULL_POINTER;
    }
    guard(|| {
        if out_cap < attachment::ATTACHMENT_KEY_LEN {
            return Err(Error::BufferTooSmall);
        }
        let mut key = attachment::generate_key()?;
        core::ptr::copy_nonoverlapping(key.as_ptr(), out, key.len());
        aead::wipe(&mut key[..]);
        Ok(())
    })
}

/// Encrypts `plaintext` into an attachment container in a caller-owned buffer.
///
/// On success `*out_len` receives the container length. When `out_cap` is too
/// small the call returns `E2EE_ERR_BUFFER_TOO_SMALL` and writes the required
/// length into `*out_len`, so a caller can size its buffer with a first call.
///
/// # Safety
///
/// Every non-null pointer must point to the stated number of readable (input)
/// or writable (output) bytes, and `out_len` must be a valid writable pointer.
#[no_mangle]
pub unsafe extern "C" fn e2ee_core_attachment_seal(
    key: *const u8,
    key_len: usize,
    aad: *const u8,
    aad_len: usize,
    plaintext: *const u8,
    plaintext_len: usize,
    chunk_size: usize,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if out.is_null() || out_len.is_null() {
        return E2EE_ERR_NULL_POINTER;
    }
    guard(|| {
        *out_len = 0;
        if key_len != attachment::ATTACHMENT_KEY_LEN {
            return Err(Error::InvalidKeyLen(key_len));
        }
        let key = borrow(key, key_len)?;
        let aad = borrow(aad, aad_len)?;
        let plaintext = borrow(plaintext, plaintext_len)?;
        attachment::validate_chunk_size(chunk_size)?;
        let required =
            attachment::sealed_len(plaintext.len(), chunk_size).ok_or(Error::LengthOverflow)?;
        if out_cap < required {
            *out_len = required;
            return Err(Error::BufferTooSmall);
        }

        let mut key_arr = [0u8; attachment::ATTACHMENT_KEY_LEN];
        key_arr.copy_from_slice(key);
        let sealed = attachment::seal(&key_arr, aad, plaintext, chunk_size);
        aead::wipe(&mut key_arr[..]);
        let sealed = sealed?;

        core::ptr::copy_nonoverlapping(sealed.as_ptr(), out, sealed.len());
        *out_len = sealed.len();
        Ok(())
    })
}

/// Decrypts an attachment container into a caller-owned buffer.
///
/// On success `*out_len` receives the plaintext length. When `out_cap` is too
/// small the call returns `E2EE_ERR_BUFFER_TOO_SMALL` and writes the required
/// length into `*out_len`. On every other failure `out` is wiped up to the
/// required length, so a partially decrypted attachment never survives a
/// failed call.
///
/// # Safety
///
/// Every non-null pointer must point to the stated number of readable (input)
/// or writable (output) bytes, and `out_len` must be a valid writable pointer.
#[no_mangle]
pub unsafe extern "C" fn e2ee_core_attachment_open(
    key: *const u8,
    key_len: usize,
    aad: *const u8,
    aad_len: usize,
    ciphertext: *const u8,
    ciphertext_len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if out.is_null() || out_len.is_null() {
        return E2EE_ERR_NULL_POINTER;
    }
    guard(|| {
        *out_len = 0;
        if key_len != attachment::ATTACHMENT_KEY_LEN {
            return Err(Error::InvalidKeyLen(key_len));
        }
        let key = borrow(key, key_len)?;
        let aad = borrow(aad, aad_len)?;
        let ciphertext = borrow(ciphertext, ciphertext_len)?;
        let required = attachment::plaintext_len(ciphertext).ok_or(Error::InvalidFormat)?;
        if out_cap < required {
            *out_len = required;
            return Err(Error::BufferTooSmall);
        }

        let mut key_arr = [0u8; attachment::ATTACHMENT_KEY_LEN];
        key_arr.copy_from_slice(key);
        let result = attachment::open(&key_arr, aad, ciphertext);
        aead::wipe(&mut key_arr[..]);

        match result {
            Ok(mut plaintext) => {
                let written = plaintext.len();
                core::ptr::copy_nonoverlapping(plaintext.as_ptr(), out, written);
                *out_len = written;
                aead::wipe(&mut plaintext[..]);
                Ok(())
            }
            Err(e) => {
                let wipe_len = core::cmp::min(out_cap, required);
                aead::wipe(slice::from_raw_parts_mut(out, wipe_len));
                *out_len = 0;
                Err(e)
            }
        }
    })
}

// ---------------------------------------------------------------------------
// Streaming attachment container (native only).
//
// A large object is sealed and opened in pieces, so a host never holds a
// whole object in memory. Each stream lives behind an opaque integer handle
// that is never reused. The output of a stream accumulates inside the handle
// and is drained with e2ee_core_attachment_stream_take, so the caller never
// has to predict the length of a piece.
//
// A handle that does not denote a stream of the requested kind, that was
// already released, or whose encryptor or decryptor was already consumed,
// returns E2EE_ERR_INVALID_HANDLE and touches nothing.
//
// An opener wipes every plaintext byte it still holds on any failure, and on
// release. A host that writes plaintext to a destination as it drains must
// therefore write to a temporary destination and discard it when the stream
// fails, because bytes it already drained cannot be taken back.
// ---------------------------------------------------------------------------

/// Creates a streaming sealer and writes its handle into `out_handle`.
///
/// The nonce prefix is generated by the library; it is never caller supplied.
///
/// # Safety
///
/// When a length is greater than zero the pointer must point to that many
/// readable bytes, and `out_handle` must be a valid writable pointer.
#[cfg(not(target_arch = "wasm32"))]
#[no_mangle]
pub unsafe extern "C" fn e2ee_core_attachment_sealer_new(
    key: *const u8,
    key_len: usize,
    aad: *const u8,
    aad_len: usize,
    chunk_size: usize,
    out_handle: *mut u64,
) -> i32 {
    if out_handle.is_null() {
        return E2EE_ERR_NULL_POINTER;
    }
    guard(|| {
        *out_handle = 0;
        let key = borrow(key, key_len)?;
        let aad = borrow(aad, aad_len)?;
        *out_handle = attachment_stream::sealer_new(key, aad, chunk_size)?;
        Ok(())
    })
}

/// Seals one piece of plaintext. The container bytes it produces wait in the
/// handle until they are drained.
///
/// # Safety
///
/// When `data_len` is greater than zero, `data` must point to that many
/// readable bytes.
#[cfg(not(target_arch = "wasm32"))]
#[no_mangle]
pub unsafe extern "C" fn e2ee_core_attachment_sealer_update(
    handle: u64,
    data: *const u8,
    data_len: usize,
) -> i32 {
    guard(|| {
        let data = borrow(data, data_len)?;
        attachment_stream::sealer_update(handle, data)
    })
}

/// Seals the final chunk. The encryptor is consumed; the handle stays until
/// it is released, so the remaining output can still be drained.
#[cfg(not(target_arch = "wasm32"))]
#[no_mangle]
pub unsafe extern "C" fn e2ee_core_attachment_sealer_finish(handle: u64) -> i32 {
    guard(|| attachment_stream::sealer_finish(handle))
}

/// Creates a streaming opener from the container header and writes its handle
/// into `out_handle`.
///
/// # Safety
///
/// When a length is greater than zero the pointer must point to that many
/// readable bytes, and `out_handle` must be a valid writable pointer.
#[cfg(not(target_arch = "wasm32"))]
#[no_mangle]
pub unsafe extern "C" fn e2ee_core_attachment_opener_new(
    key: *const u8,
    key_len: usize,
    aad: *const u8,
    aad_len: usize,
    header: *const u8,
    header_len: usize,
    out_handle: *mut u64,
) -> i32 {
    if out_handle.is_null() {
        return E2EE_ERR_NULL_POINTER;
    }
    guard(|| {
        *out_handle = 0;
        let key = borrow(key, key_len)?;
        let aad = borrow(aad, aad_len)?;
        let header = borrow(header, header_len)?;
        *out_handle = attachment_stream::opener_new(key, aad, header)?;
        Ok(())
    })
}

/// Opens one piece of ciphertext. The plaintext it produces waits in the
/// handle until it is drained.
///
/// # Safety
///
/// When `data_len` is greater than zero, `data` must point to that many
/// readable bytes.
#[cfg(not(target_arch = "wasm32"))]
#[no_mangle]
pub unsafe extern "C" fn e2ee_core_attachment_opener_update(
    handle: u64,
    data: *const u8,
    data_len: usize,
) -> i32 {
    guard(|| {
        let data = borrow(data, data_len)?;
        attachment_stream::opener_update(handle, data)
    })
}

/// Opens the final chunk and consumes the decryptor.
#[cfg(not(target_arch = "wasm32"))]
#[no_mangle]
pub unsafe extern "C" fn e2ee_core_attachment_opener_finish(handle: u64) -> i32 {
    guard(|| attachment_stream::opener_finish(handle))
}

/// Copies at most `out_cap` pending bytes into `out` and removes them from
/// the handle. `*out_len` receives the number of bytes copied; zero means the
/// handle has nothing pending.
///
/// # Safety
///
/// `out` must point to `out_cap` writable bytes and `out_len` must be a valid
/// writable pointer.
#[cfg(not(target_arch = "wasm32"))]
#[no_mangle]
pub unsafe extern "C" fn e2ee_core_attachment_stream_take(
    handle: u64,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if out.is_null() || out_len.is_null() {
        return E2EE_ERR_NULL_POINTER;
    }
    guard(|| {
        *out_len = 0;
        let buf = slice::from_raw_parts_mut(out, out_cap);
        *out_len = attachment_stream::take(handle, buf)?;
        Ok(())
    })
}

/// Releases a stream handle. The plaintext an opener still holds is wiped.
///
/// An unknown or already released handle returns `E2EE_ERR_INVALID_HANDLE`.
#[cfg(not(target_arch = "wasm32"))]
#[no_mangle]
pub unsafe extern "C" fn e2ee_core_attachment_stream_release(handle: u64) -> i32 {
    guard(|| attachment_stream::release(handle))
}

// ---------------------------------------------------------------------------
// Signal 1:1 sessions (native only).
//
// A device is addressed by an opaque integer handle whose state lives in
// `crate::signal_handle`. The boundary only marshals arguments and copies
// results: every key agreement, ratchet, signature and encryption operation is
// performed by libsignal inside `crate::signal`. No entry point exports a
// private key or session secret, and no failure can fall back to plaintext.
// ---------------------------------------------------------------------------

/// Creates a Signal device and writes its handle into `out_handle`.
///
/// The device identity key and the local registration id are generated by the
/// library from `crate::rng`; the registration id is not caller-supplied.
/// `device_id` must be in `1..=127`; anything else returns
/// `E2EE_ERR_SIGNAL_INVALID_ADDRESS`.
///
/// # Safety
///
/// When `account_len > 0`, `account` must point to `account_len` readable
/// bytes, and `out_handle` must be a valid writable pointer.
#[cfg(not(target_arch = "wasm32"))]
#[no_mangle]
pub unsafe extern "C" fn e2ee_core_signal_device_new(
    account: *const u8,
    account_len: usize,
    device_id: u32,
    out_handle: *mut u64,
) -> i32 {
    if out_handle.is_null() {
        return E2EE_ERR_NULL_POINTER;
    }
    guard(|| {
        let account = borrow(account, account_len)?;
        let account = core::str::from_utf8(account).map_err(|_| Error::SignalInvalidAddress)?;
        let handle = signal_handle::create(account, device_id)?;
        *out_handle = handle;
        Ok(())
    })
}

/// Releases a Signal device handle.
///
/// An unknown or already released handle returns `E2EE_ERR_INVALID_HANDLE`.
/// The device and its in-memory stores are dropped while the registry write
/// lock is held.
///
/// # Safety
///
/// The caller must not release a handle while another call is still using it.
#[cfg(not(target_arch = "wasm32"))]
#[no_mangle]
pub unsafe extern "C" fn e2ee_core_signal_device_release(handle: u64) -> i32 {
    guard(|| signal_handle::release(handle))
}

/// Writes the device's serialized public Signal identity key into `out`.
///
/// On success `*out_len` receives the key length. On failure nothing is
/// written and `*out_len` is 0.
///
/// # Safety
///
/// `out` must point to `out_cap` writable bytes and `out_len` must be a valid
/// writable pointer.
#[cfg(not(target_arch = "wasm32"))]
#[no_mangle]
pub unsafe extern "C" fn e2ee_core_signal_identity_public_key(
    handle: u64,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if out.is_null() || out_len.is_null() {
        return E2EE_ERR_NULL_POINTER;
    }
    guard(|| {
        *out_len = 0;
        let key = signal_handle::identity_public_key(handle)?;
        if out_cap < key.len() {
            return Err(Error::BufferTooSmall);
        }
        slice::from_raw_parts_mut(out, out_cap)[..key.len()].copy_from_slice(&key);
        *out_len = key.len();
        Ok(())
    })
}

/// Generates a pre-key bundle and encodes it as the versioned blob documented
/// in `docs/ffi-contract.md`.
///
/// When `out_cap` is too small the call returns
/// `E2EE_ERR_BUFFER_TOO_SMALL` and writes the required length into `*out_len`,
/// so the caller can size its buffer with a first call. The first call still
/// generates and stores fresh pre-keys for the requested ids, and the retry
/// with the reported capacity replaces those records with a fresh bundle, so
/// the returned blob always matches the private records currently stored.
///
/// # Safety
///
/// `out` must point to `out_cap` writable bytes and `out_len` must be a valid
/// writable pointer.
#[cfg(not(target_arch = "wasm32"))]
#[no_mangle]
pub unsafe extern "C" fn e2ee_core_signal_pre_key_bundle_generate(
    handle: u64,
    now_ms: i64,
    pre_key_id: u32,
    signed_pre_key_id: u32,
    kyber_pre_key_id: u32,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if out.is_null() || out_len.is_null() {
        return E2EE_ERR_NULL_POINTER;
    }
    guard(|| {
        *out_len = 0;
        let blob = signal_handle::generate_pre_key_bundle(
            handle,
            now_ms,
            pre_key_id,
            signed_pre_key_id,
            kyber_pre_key_id,
        )?;
        if out_cap < blob.len() {
            *out_len = blob.len();
            return Err(Error::BufferTooSmall);
        }
        slice::from_raw_parts_mut(out, out_cap)[..blob.len()].copy_from_slice(&blob);
        *out_len = blob.len();
        Ok(())
    })
}

/// Initiates a Signal session with a remote device from an encoded pre-key
/// bundle blob.
///
/// `now_ms` is Unix time in milliseconds; a negative or unrepresentable value
/// returns `E2EE_ERR_SIGNAL_INVALID_TIMESTAMP`. A malformed blob returns
/// `E2EE_ERR_SIGNAL_INVALID_BUNDLE`; a bundle whose signature does not verify
/// is reported as `E2EE_ERR_SIGNAL_INVALID_BUNDLE` as well.
///
/// # Safety
///
/// `remote_account` must point to `remote_account_len` readable bytes and
/// `bundle` must point to `bundle_len` readable bytes.
#[cfg(not(target_arch = "wasm32"))]
#[no_mangle]
pub unsafe extern "C" fn e2ee_core_signal_session_initiate(
    handle: u64,
    remote_account: *const u8,
    remote_account_len: usize,
    remote_device_id: u32,
    bundle: *const u8,
    bundle_len: usize,
    now_ms: i64,
) -> i32 {
    guard(|| {
        let remote_account = borrow(remote_account, remote_account_len)?;
        let remote_account =
            core::str::from_utf8(remote_account).map_err(|_| Error::SignalInvalidAddress)?;
        let bundle = borrow(bundle, bundle_len)?;
        signal_handle::initiate_session(handle, remote_account, remote_device_id, bundle, now_ms)
    })
}

/// Encrypts `plaintext` for a remote Signal device.
///
/// On success `*out_len` receives the ciphertext length and `*out_kind`
/// receives `1` for a PreKey message or `2` for a Whisper message. When
/// `out_cap` is too small the call returns `E2EE_ERR_BUFFER_TOO_SMALL`,
/// writes the required length into `*out_len` and leaves `*out_kind` at 0;
/// because libsignal has already produced (and consumed ratchet state for)
/// that message, the retry produces a fresh ciphertext that must be the one
/// sent. A negative `now_ms` returns `E2EE_ERR_SIGNAL_INVALID_TIMESTAMP`.
///
/// # Safety
///
/// Every non-null pointer must point to the stated number of readable (input)
/// or writable (output) bytes, and `out_len` and `out_kind` must be valid
/// writable pointers.
#[cfg(not(target_arch = "wasm32"))]
#[no_mangle]
pub unsafe extern "C" fn e2ee_core_signal_seal(
    handle: u64,
    remote_account: *const u8,
    remote_account_len: usize,
    remote_device_id: u32,
    plaintext: *const u8,
    plaintext_len: usize,
    now_ms: i64,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
    out_kind: *mut u8,
) -> i32 {
    if out.is_null() || out_len.is_null() || out_kind.is_null() {
        return E2EE_ERR_NULL_POINTER;
    }
    guard(|| {
        *out_len = 0;
        *out_kind = 0;
        let remote_account = borrow(remote_account, remote_account_len)?;
        let remote_account =
            core::str::from_utf8(remote_account).map_err(|_| Error::SignalInvalidAddress)?;
        let plaintext = borrow(plaintext, plaintext_len)?;
        let sealed =
            signal_handle::seal(handle, remote_account, remote_device_id, plaintext, now_ms)?;
        let bytes = sealed.bytes();
        if out_cap < bytes.len() {
            *out_len = bytes.len();
            return Err(Error::BufferTooSmall);
        }
        slice::from_raw_parts_mut(out, out_cap)[..bytes.len()].copy_from_slice(bytes);
        *out_len = bytes.len();
        *out_kind = match sealed.kind() {
            SignalMessageKind::PreKey => 1,
            SignalMessageKind::Whisper => 2,
        };
        Ok(())
    })
}

/// Reports whether a session with the remote address already exists.
///
/// On success `*out_exists` receives 1 when a session record exists and 0
/// otherwise. On failure `*out_exists` is 0 and a status code is returned; an
/// unknown handle returns `E2EE_ERR_INVALID_HANDLE` and a malformed address
/// returns `E2EE_ERR_SIGNAL_INVALID_ADDRESS`. A null `out_exists` returns
/// `E2EE_ERR_NULL_POINTER` before anything else happens.
///
/// The call reads session state only: it never initiates a session, never
/// archives an existing one and never advances a ratchet, so a caller may ask
/// before deciding whether a pre-key bundle is needed.
///
/// # Safety
///
/// `remote_account` must point to `remote_account_len` readable bytes and
/// `out_exists` must be a valid writable pointer.
#[cfg(not(target_arch = "wasm32"))]
#[no_mangle]
pub unsafe extern "C" fn e2ee_core_signal_session_exists(
    handle: u64,
    remote_account: *const u8,
    remote_account_len: usize,
    remote_device_id: u32,
    out_exists: *mut u8,
) -> i32 {
    if out_exists.is_null() {
        return E2EE_ERR_NULL_POINTER;
    }
    guard(|| {
        *out_exists = 0;
        let remote_account = borrow(remote_account, remote_account_len)?;
        let remote_account =
            core::str::from_utf8(remote_account).map_err(|_| Error::SignalInvalidAddress)?;
        let exists = signal_handle::session_exists(handle, remote_account, remote_device_id)?;
        *out_exists = u8::from(exists);
        Ok(())
    })
}

/// Recreates a Signal device from a state blob produced by
/// [`e2ee_core_signal_state_export`].
///
/// `state` must point to `state_len` readable bytes. A blob bound to another
/// account or device, of another version, truncated or carrying trailing bytes
/// returns `E2EE_ERR_SIGNAL_INVALID_STATE`. A null `out_handle` returns
/// `E2EE_ERR_NULL_POINTER` before anything is loaded.
///
/// # Safety
///
/// `account` must point to `account_len` readable bytes, `state` must point
/// to `state_len` readable bytes and `out_handle` must be a valid writable
/// pointer.
#[cfg(not(target_arch = "wasm32"))]
#[no_mangle]
pub unsafe extern "C" fn e2ee_core_signal_device_create_from_state(
    account: *const u8,
    account_len: usize,
    device_id: u32,
    state: *const u8,
    state_len: usize,
    out_handle: *mut u64,
) -> i32 {
    if out_handle.is_null() {
        return E2EE_ERR_NULL_POINTER;
    }
    guard(|| {
        *out_handle = 0;
        let account = borrow(account, account_len)?;
        let account =
            core::str::from_utf8(account).map_err(|_| Error::SignalInvalidAddress)?;
        let state = borrow(state, state_len)?;
        *out_handle = signal_handle::create_from_state(account, device_id, state)?;
        Ok(())
    })
}

/// Encodes the whole protocol state of `handle` into `out`.
///
/// The bytes written contain the identity private key, every session secret
/// and every pre-key private record. The caller owns them, must place them in
/// protected storage and must never log them.
///
/// Exporting is a pure read: no ratchet, session or pre-key state is consumed,
/// so a call that reports `E2EE_ERR_BUFFER_TOO_SMALL` may be retried with a
/// larger buffer and produces the same bytes. On that failure `*out_len`
/// receives the required length, nothing is written and the caller's buffer is
/// wiped.
///
/// # Safety
///
/// `out` must point to `out_cap` writable bytes and `out_len` must be a
/// valid writable pointer.
#[cfg(not(target_arch = "wasm32"))]
#[no_mangle]
pub unsafe extern "C" fn e2ee_core_signal_state_export(
    handle: u64,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if out.is_null() || out_len.is_null() {
        return E2EE_ERR_NULL_POINTER;
    }
    guard(|| {
        *out_len = 0;
        let mut blob = signal_handle::export_state(handle)?;
        let required = blob.len();
        if out_cap < required {
            *out_len = required;
            aead::wipe(&mut blob[..]);
            aead::wipe(slice::from_raw_parts_mut(out, out_cap));
            return Err(Error::BufferTooSmall);
        }
        slice::from_raw_parts_mut(out, out_cap)[..required].copy_from_slice(&blob);
        aead::wipe(&mut blob[..]);
        *out_len = required;
        Ok(())
    })
}

/// Writes the identity public key and the device id carried by a pre-key
/// bundle blob.
///
/// The blob is decoded and validated exactly as it is for session initiation,
/// so a caller can bind the bundled identity to the identity an authenticated
/// directory entry published before spending any key material. A malformed
/// blob returns `E2EE_ERR_SIGNAL_INVALID_BUNDLE`. On every failure nothing is
/// written, `*out_len` is 0 and `*out_device_id` is 0.
///
/// # Safety
///
/// `bundle` must point to `bundle_len` readable bytes, `out` must point to
/// `out_cap` writable bytes and `out_len` and `out_device_id` must be valid
/// writable pointers.
#[cfg(not(target_arch = "wasm32"))]
#[no_mangle]
pub unsafe extern "C" fn e2ee_core_signal_bundle_identity(
    bundle: *const u8,
    bundle_len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
    out_device_id: *mut u8,
) -> i32 {
    if out.is_null() || out_len.is_null() || out_device_id.is_null() {
        return E2EE_ERR_NULL_POINTER;
    }
    guard(|| {
        *out_len = 0;
        *out_device_id = 0;
        let bundle = borrow(bundle, bundle_len)?;
        let (identity, device_id) = signal_handle::bundle_identity(bundle)?;
        if out_cap < identity.len() {
            return Err(Error::BufferTooSmall);
        }
        slice::from_raw_parts_mut(out, out_cap)[..identity.len()].copy_from_slice(&identity);
        *out_len = identity.len();
        *out_device_id = device_id;
        Ok(())
    })
}

/// Decrypts a Signal message received from a remote device.
///
/// `kind` must be `1` (PreKey) or `2` (Whisper); any other value returns
/// `E2EE_ERR_SIGNAL_INVALID_MESSAGE`. On success `*out_len` receives the
/// plaintext length.
///
/// `out_cap` must be at least `ciphertext_len`. If it is smaller, the call
/// returns `E2EE_ERR_BUFFER_TOO_SMALL` with the output buffer zeroed and
/// `*out_len = 0` before attempting decryption, so no ratchet, session or
/// pre-key state is consumed and the same ciphertext can be retried once a
/// large enough buffer is supplied. A decrypted plaintext is never longer than
/// its ciphertext, so `out_cap >= ciphertext_len` is always sufficient; the
/// post-decryption length check remains only as a defensive guard.
///
/// On every other failure the whole `out_cap` output buffer is wiped with
/// zeros, `*out_len` is set to 0, and a status code is returned. If `out` or
/// `out_len` is null the call returns `E2EE_ERR_NULL_POINTER` before touching
/// any buffer.
///
/// # Safety
///
/// Every non-null pointer must point to the stated number of readable (input)
/// or writable (output) bytes, and `out_len` must be a valid writable pointer.
#[cfg(not(target_arch = "wasm32"))]
#[no_mangle]
pub unsafe extern "C" fn e2ee_core_signal_open(
    handle: u64,
    remote_account: *const u8,
    remote_account_len: usize,
    remote_device_id: u32,
    kind: u8,
    ciphertext: *const u8,
    ciphertext_len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if out.is_null() || out_len.is_null() {
        return E2EE_ERR_NULL_POINTER;
    }
    guard(|| {
        *out_len = 0;
        // Wipe the whole caller buffer up front so every failure path,
        // including a panic caught by `guard`, leaves no plaintext behind.
        // Bytes are only written after a complete decryption and capacity
        // check.
        aead::wipe(slice::from_raw_parts_mut(out, out_cap));
        let remote_account = borrow(remote_account, remote_account_len)?;
        let remote_account =
            core::str::from_utf8(remote_account).map_err(|_| Error::SignalInvalidAddress)?;
        let ciphertext = borrow(ciphertext, ciphertext_len)?;
        // A decrypted plaintext is never longer than its ciphertext, so an
        // output buffer smaller than the ciphertext can never hold the result.
        // Reject it before decrypting: libsignal's decrypt commits ratchet,
        // session and pre-key state, and consuming a message the caller could
        // not receive would lose it permanently.
        if out_cap < ciphertext.len() {
            return Err(Error::BufferTooSmall);
        }
        let mut plaintext =
            signal_handle::open(handle, remote_account, remote_device_id, kind, ciphertext)?;
        // Defensive guard only; the pre-check above already guarantees room.
        if out_cap < plaintext.len() {
            aead::wipe(&mut plaintext[..]);
            return Err(Error::BufferTooSmall);
        }
        let dest = slice::from_raw_parts_mut(out, out_cap);
        dest[..plaintext.len()].copy_from_slice(&plaintext);
        let written = plaintext.len();
        aead::wipe(&mut plaintext[..]);
        *out_len = written;
        Ok(())
    })
}

// ---------------------------------------------------------------------------
// MLS (RFC 9420) groups (native only).
//
// A device is addressed by an opaque integer handle whose state lives in
// `crate::mls_handle`. The boundary only marshals arguments and copies
// results: every TreeKEM, HPKE, AEAD, key schedule and signature operation is
// performed by OpenMLS inside `crate::mls`. No entry point exports a private
// key, a group secret or an exporter secret, and no failure can fall back to
// plaintext.
//
// Capacity contract: an operation whose result cannot be produced twice
// (`group_join`, `add_member`, `remove_member`, `receive`) checks the caller's
// capacity *before* it touches any state, so `E2EE_ERR_BUFFER_TOO_SMALL`
// never consumes a message or a commit. The required capacities are reported
// by `e2ee_core_mls_limits`.
// ---------------------------------------------------------------------------

/// Writes the boundary limits a caller must respect.
///
/// # Safety
///
/// Every pointer must be a valid writable pointer.
#[cfg(not(target_arch = "wasm32"))]
#[no_mangle]
pub unsafe extern "C" fn e2ee_core_mls_limits(
    out_max_plaintext: *mut usize,
    out_max_control: *mut usize,
    out_max_group_id: *mut usize,
    out_max_identity: *mut usize,
) -> i32 {
    if out_max_plaintext.is_null()
        || out_max_control.is_null()
        || out_max_group_id.is_null()
        || out_max_identity.is_null()
    {
        return E2EE_ERR_NULL_POINTER;
    }
    *out_max_plaintext = mls_handle::MLS_MAX_PLAINTEXT_LEN;
    *out_max_control = mls_handle::MLS_MAX_CONTROL_LEN;
    *out_max_group_id = mls_handle::MLS_MAX_GROUP_ID_LEN;
    *out_max_identity = mls_handle::MLS_MAX_IDENTITY_LEN;
    E2EE_ERR_OK
}

/// Creates an MLS device and writes its handle into `out_handle`.
///
/// `identity` must be non-empty and at most `MLS_MAX_IDENTITY_LEN` bytes;
/// anything else returns `E2EE_ERR_MLS_INVALID_IDENTITY`.
///
/// # Safety
///
/// When `identity_len > 0`, `identity` must point to `identity_len` readable
/// bytes, and `out_handle` must be a valid writable pointer.
#[cfg(not(target_arch = "wasm32"))]
#[no_mangle]
pub unsafe extern "C" fn e2ee_core_mls_device_new(
    identity: *const u8,
    identity_len: usize,
    out_handle: *mut u64,
) -> i32 {
    if out_handle.is_null() {
        return E2EE_ERR_NULL_POINTER;
    }
    guard(|| {
        *out_handle = 0;
        let identity = borrow(identity, identity_len)?;
        *out_handle = mls_handle::create(identity)?;
        Ok(())
    })
}

/// Creates an MLS device from a snapshot produced by
/// [`e2ee_core_mls_state_export`].
///
/// A malformed, truncated, padded or foreign-version snapshot returns
/// `E2EE_ERR_MLS_INVALID_STATE` and no device is created.
///
/// # Safety
///
/// `state` must point to `state_len` readable bytes and `out_handle` must be a
/// valid writable pointer.
#[cfg(not(target_arch = "wasm32"))]
#[no_mangle]
pub unsafe extern "C" fn e2ee_core_mls_device_create_from_state(
    state: *const u8,
    state_len: usize,
    out_handle: *mut u64,
) -> i32 {
    if out_handle.is_null() {
        return E2EE_ERR_NULL_POINTER;
    }
    guard(|| {
        *out_handle = 0;
        let state = borrow(state, state_len)?;
        *out_handle = mls_handle::create_from_state(state)?;
        Ok(())
    })
}

/// Releases an MLS device handle.
///
/// An unknown or already released handle returns `E2EE_ERR_INVALID_HANDLE`.
///
/// # Safety
///
/// The caller must not release a handle while another call is still using it.
#[cfg(not(target_arch = "wasm32"))]
#[no_mangle]
pub unsafe extern "C" fn e2ee_core_mls_device_release(handle: u64) -> i32 {
    guard(|| mls_handle::release(handle))
}

/// Encodes the whole device state of `handle` into `out`.
///
/// The bytes contain the MLS signature private key, every group secret and
/// every KeyPackage private record. The caller owns them, must place them in
/// protected storage and must never log them.
///
/// Exporting is a pure read, so a call that reports
/// `E2EE_ERR_BUFFER_TOO_SMALL` may be retried with a larger buffer and
/// produces the same bytes. On that failure `*out_len` receives the required
/// length and the caller's buffer is wiped.
///
/// # Safety
///
/// `out` must point to `out_cap` writable bytes and `out_len` must be a valid
/// writable pointer.
#[cfg(not(target_arch = "wasm32"))]
#[no_mangle]
pub unsafe extern "C" fn e2ee_core_mls_state_export(
    handle: u64,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if out.is_null() || out_len.is_null() {
        return E2EE_ERR_NULL_POINTER;
    }
    guard(|| {
        *out_len = 0;
        let mut blob = mls_handle::export_state(handle)?;
        let required = blob.len();
        if out_cap < required {
            *out_len = required;
            aead::wipe(&mut blob[..]);
            aead::wipe(slice::from_raw_parts_mut(out, out_cap));
            return Err(Error::BufferTooSmall);
        }
        slice::from_raw_parts_mut(out, out_cap)[..required].copy_from_slice(&blob);
        aead::wipe(&mut blob[..]);
        *out_len = required;
        Ok(())
    })
}

/// Writes the MLS signature public key of `handle` into `out`.
///
/// # Safety
///
/// `out` must point to `out_cap` writable bytes and `out_len` must be a valid
/// writable pointer.
#[cfg(not(target_arch = "wasm32"))]
#[no_mangle]
pub unsafe extern "C" fn e2ee_core_mls_signature_public_key(
    handle: u64,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if out.is_null() || out_len.is_null() {
        return E2EE_ERR_NULL_POINTER;
    }
    guard(|| {
        *out_len = 0;
        let key = mls_handle::signature_public_key(handle)?;
        if out_cap < key.len() {
            return Err(Error::BufferTooSmall);
        }
        slice::from_raw_parts_mut(out, out_cap)[..key.len()].copy_from_slice(&key);
        *out_len = key.len();
        Ok(())
    })
}

/// Generates a fresh KeyPackage for `handle` and writes it into `out`.
///
/// Generating stores the private init key of the new KeyPackage. A call that
/// reports `E2EE_ERR_BUFFER_TOO_SMALL` writes the required length into
/// `*out_len`; the retry generates a *fresh* KeyPackage, and the caller must
/// publish the one it actually received.
///
/// # Safety
///
/// `out` must point to `out_cap` writable bytes and `out_len` must be a valid
/// writable pointer.
#[cfg(not(target_arch = "wasm32"))]
#[no_mangle]
pub unsafe extern "C" fn e2ee_core_mls_key_package_generate(
    handle: u64,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if out.is_null() || out_len.is_null() {
        return E2EE_ERR_NULL_POINTER;
    }
    guard(|| {
        *out_len = 0;
        let blob = mls_handle::key_package_generate(handle)?;
        let required = blob.len();
        if out_cap < required {
            *out_len = required;
            return Err(Error::BufferTooSmall);
        }
        slice::from_raw_parts_mut(out, out_cap)[..required].copy_from_slice(&blob);
        *out_len = required;
        Ok(())
    })
}

/// Writes the identity and the signature public key an unvalidated KeyPackage
/// claims.
///
/// Nothing is verified: the caller uses this to bind a KeyPackage to an
/// authenticated directory entry before spending key material on it. On every
/// failure nothing is written and both lengths are 0.
///
/// # Safety
///
/// `key_package` must point to `key_package_len` readable bytes, both output
/// buffers must point to their stated capacity, and both length pointers must
/// be valid writable pointers.
#[cfg(not(target_arch = "wasm32"))]
#[no_mangle]
pub unsafe extern "C" fn e2ee_core_mls_key_package_identity(
    key_package: *const u8,
    key_package_len: usize,
    out_identity: *mut u8,
    out_identity_cap: usize,
    out_identity_len: *mut usize,
    out_signature_key: *mut u8,
    out_signature_key_cap: usize,
    out_signature_key_len: *mut usize,
) -> i32 {
    if out_identity.is_null()
        || out_identity_len.is_null()
        || out_signature_key.is_null()
        || out_signature_key_len.is_null()
    {
        return E2EE_ERR_NULL_POINTER;
    }
    guard(|| {
        *out_identity_len = 0;
        *out_signature_key_len = 0;
        let key_package = borrow(key_package, key_package_len)?;
        let (identity, signature_key) = mls_handle::key_package_identity(key_package)?;
        if out_identity_cap < identity.len() || out_signature_key_cap < signature_key.len() {
            return Err(Error::BufferTooSmall);
        }
        slice::from_raw_parts_mut(out_identity, out_identity_cap)[..identity.len()]
            .copy_from_slice(&identity);
        slice::from_raw_parts_mut(out_signature_key, out_signature_key_cap)[..signature_key.len()]
            .copy_from_slice(&signature_key);
        *out_identity_len = identity.len();
        *out_signature_key_len = signature_key.len();
        Ok(())
    })
}

/// Creates a group with this device as the only member, at epoch 0.
///
/// # Safety
///
/// `group_id` must point to `group_id_len` readable bytes.
#[cfg(not(target_arch = "wasm32"))]
#[no_mangle]
pub unsafe extern "C" fn e2ee_core_mls_group_create(
    handle: u64,
    group_id: *const u8,
    group_id_len: usize,
) -> i32 {
    guard(|| {
        let group_id = borrow(group_id, group_id_len)?;
        mls_handle::group_create(handle, group_id)
    })
}

/// Joins a group from a Welcome message and writes the group id it carries.
///
/// `out_cap` must be at least `MLS_MAX_GROUP_ID_LEN`. Joining stores group
/// state and cannot be repeated, so a smaller buffer is rejected before
/// anything is joined.
///
/// # Safety
///
/// `welcome` must point to `welcome_len` readable bytes, `out` must point to
/// `out_cap` writable bytes and `out_len` must be a valid writable pointer.
#[cfg(not(target_arch = "wasm32"))]
#[no_mangle]
pub unsafe extern "C" fn e2ee_core_mls_group_join(
    handle: u64,
    welcome: *const u8,
    welcome_len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if out.is_null() || out_len.is_null() {
        return E2EE_ERR_NULL_POINTER;
    }
    guard(|| {
        *out_len = 0;
        if out_cap < mls_handle::MLS_MAX_GROUP_ID_LEN {
            *out_len = mls_handle::MLS_MAX_GROUP_ID_LEN;
            return Err(Error::BufferTooSmall);
        }
        let welcome = borrow(welcome, welcome_len)?;
        let group_id = mls_handle::group_join(handle, welcome)?;
        slice::from_raw_parts_mut(out, out_cap)[..group_id.len()].copy_from_slice(&group_id);
        *out_len = group_id.len();
        Ok(())
    })
}

/// Adds a member from its KeyPackage and writes the Commit and the Welcome.
///
/// Both output capacities must be at least `MLS_MAX_CONTROL_LEN`. Adding a
/// member advances the epoch and cannot be repeated, so a smaller buffer is
/// rejected before anything is committed.
///
/// # Safety
///
/// Every non-null pointer must point to the stated number of readable (input)
/// or writable (output) bytes.
#[cfg(not(target_arch = "wasm32"))]
#[no_mangle]
pub unsafe extern "C" fn e2ee_core_mls_add_member(
    handle: u64,
    group_id: *const u8,
    group_id_len: usize,
    key_package: *const u8,
    key_package_len: usize,
    out_commit: *mut u8,
    out_commit_cap: usize,
    out_commit_len: *mut usize,
    out_welcome: *mut u8,
    out_welcome_cap: usize,
    out_welcome_len: *mut usize,
) -> i32 {
    if out_commit.is_null()
        || out_commit_len.is_null()
        || out_welcome.is_null()
        || out_welcome_len.is_null()
    {
        return E2EE_ERR_NULL_POINTER;
    }
    guard(|| {
        *out_commit_len = 0;
        *out_welcome_len = 0;
        if out_commit_cap < mls_handle::MLS_MAX_CONTROL_LEN
            || out_welcome_cap < mls_handle::MLS_MAX_CONTROL_LEN
        {
            *out_commit_len = mls_handle::MLS_MAX_CONTROL_LEN;
            *out_welcome_len = mls_handle::MLS_MAX_CONTROL_LEN;
            return Err(Error::BufferTooSmall);
        }
        let group_id = borrow(group_id, group_id_len)?;
        let key_package = borrow(key_package, key_package_len)?;
        let (commit, welcome) = mls_handle::add_member(handle, group_id, key_package)?;
        slice::from_raw_parts_mut(out_commit, out_commit_cap)[..commit.len()]
            .copy_from_slice(&commit);
        slice::from_raw_parts_mut(out_welcome, out_welcome_cap)[..welcome.len()]
            .copy_from_slice(&welcome);
        *out_commit_len = commit.len();
        *out_welcome_len = welcome.len();
        Ok(())
    })
}

/// Removes the member with the given identity and writes the Commit.
///
/// `out_cap` must be at least `MLS_MAX_CONTROL_LEN`; a smaller buffer is
/// rejected before anything is committed.
///
/// # Safety
///
/// Every non-null pointer must point to the stated number of readable (input)
/// or writable (output) bytes.
#[cfg(not(target_arch = "wasm32"))]
#[no_mangle]
pub unsafe extern "C" fn e2ee_core_mls_remove_member(
    handle: u64,
    group_id: *const u8,
    group_id_len: usize,
    identity: *const u8,
    identity_len: usize,
    out_commit: *mut u8,
    out_commit_cap: usize,
    out_commit_len: *mut usize,
) -> i32 {
    if out_commit.is_null() || out_commit_len.is_null() {
        return E2EE_ERR_NULL_POINTER;
    }
    guard(|| {
        *out_commit_len = 0;
        if out_commit_cap < mls_handle::MLS_MAX_CONTROL_LEN {
            *out_commit_len = mls_handle::MLS_MAX_CONTROL_LEN;
            return Err(Error::BufferTooSmall);
        }
        let group_id = borrow(group_id, group_id_len)?;
        let identity = borrow(identity, identity_len)?;
        let commit = mls_handle::remove_member(handle, group_id, identity)?;
        slice::from_raw_parts_mut(out_commit, out_commit_cap)[..commit.len()]
            .copy_from_slice(&commit);
        *out_commit_len = commit.len();
        Ok(())
    })
}

/// Encrypts `plaintext` in the group's current epoch.
///
/// `plaintext_len` must not exceed `MLS_MAX_PLAINTEXT_LEN`; a longer plaintext
/// is rejected before any state is touched.
///
/// A call that reports `E2EE_ERR_BUFFER_TOO_SMALL` has already advanced the
/// sender state, so the retry produces a *fresh* ciphertext that must be the
/// one actually sent.
///
/// # Safety
///
/// Every non-null pointer must point to the stated number of readable (input)
/// or writable (output) bytes.
#[cfg(not(target_arch = "wasm32"))]
#[no_mangle]
pub unsafe extern "C" fn e2ee_core_mls_seal(
    handle: u64,
    group_id: *const u8,
    group_id_len: usize,
    plaintext: *const u8,
    plaintext_len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if out.is_null() || out_len.is_null() {
        return E2EE_ERR_NULL_POINTER;
    }
    guard(|| {
        *out_len = 0;
        let group_id = borrow(group_id, group_id_len)?;
        let plaintext = borrow(plaintext, plaintext_len)?;
        if plaintext.len() > mls_handle::MLS_MAX_PLAINTEXT_LEN {
            return Err(Error::MlsLimitExceeded);
        }
        let ciphertext = mls_handle::seal(handle, group_id, plaintext)?;
        let required = ciphertext.len();
        if out_cap < required {
            *out_len = required;
            return Err(Error::BufferTooSmall);
        }
        slice::from_raw_parts_mut(out, out_cap)[..required].copy_from_slice(&ciphertext);
        *out_len = required;
        Ok(())
    })
}

/// Verifies and processes an incoming MLS message.
///
/// On success `*out_kind` is `1` for an application message, with the
/// plaintext written into `out`, or `2` for a Commit that was verified,
/// applied and merged, with the new epoch written into `*out_epoch`.
///
/// `out_cap` must be at least `MLS_MAX_PLAINTEXT_LEN`. Receiving consumes the
/// message key and cannot be repeated, so a smaller buffer is rejected before
/// anything is processed: the same message can then be retried once a large
/// enough buffer is supplied.
///
/// On every failure the whole output buffer is wiped, `*out_len` is 0,
/// `*out_kind` is 0 and `*out_epoch` is 0.
///
/// # Safety
///
/// Every non-null pointer must point to the stated number of readable (input)
/// or writable (output) bytes.
#[cfg(not(target_arch = "wasm32"))]
#[no_mangle]
pub unsafe extern "C" fn e2ee_core_mls_receive(
    handle: u64,
    group_id: *const u8,
    group_id_len: usize,
    message: *const u8,
    message_len: usize,
    out_kind: *mut u8,
    out_epoch: *mut u64,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if out.is_null() || out_len.is_null() || out_kind.is_null() || out_epoch.is_null() {
        return E2EE_ERR_NULL_POINTER;
    }
    guard(|| {
        *out_len = 0;
        *out_kind = 0;
        *out_epoch = 0;
        // Wipe the caller's buffer up front so every failure path, including a
        // panic caught by `guard`, leaves no plaintext behind.
        aead::wipe(slice::from_raw_parts_mut(out, out_cap));
        if out_cap < mls_handle::MLS_MAX_PLAINTEXT_LEN {
            *out_len = mls_handle::MLS_MAX_PLAINTEXT_LEN;
            return Err(Error::BufferTooSmall);
        }
        let group_id = borrow(group_id, group_id_len)?;
        let message = borrow(message, message_len)?;
        match mls_handle::receive(handle, group_id, message)? {
            mls_handle::Received::Application(mut plaintext) => {
                let written = plaintext.len();
                slice::from_raw_parts_mut(out, out_cap)[..written].copy_from_slice(&plaintext);
                aead::wipe(&mut plaintext[..]);
                *out_len = written;
                *out_kind = 1;
            }
            mls_handle::Received::Commit { epoch } => {
                *out_kind = 2;
                *out_epoch = epoch;
            }
        }
        Ok(())
    })
}

/// Writes the current epoch of the local group state into `out_epoch`.
///
/// # Safety
///
/// `group_id` must point to `group_id_len` readable bytes and `out_epoch`
/// must be a valid writable pointer.
#[cfg(not(target_arch = "wasm32"))]
#[no_mangle]
pub unsafe extern "C" fn e2ee_core_mls_epoch(
    handle: u64,
    group_id: *const u8,
    group_id_len: usize,
    out_epoch: *mut u64,
) -> i32 {
    if out_epoch.is_null() {
        return E2EE_ERR_NULL_POINTER;
    }
    guard(|| {
        *out_epoch = 0;
        let group_id = borrow(group_id, group_id_len)?;
        *out_epoch = mls_handle::epoch(handle, group_id)?;
        Ok(())
    })
}

/// Writes the number of members currently in the group into `out_count`.
///
/// # Safety
///
/// `group_id` must point to `group_id_len` readable bytes and `out_count`
/// must be a valid writable pointer.
#[cfg(not(target_arch = "wasm32"))]
#[no_mangle]
pub unsafe extern "C" fn e2ee_core_mls_member_count(
    handle: u64,
    group_id: *const u8,
    group_id_len: usize,
    out_count: *mut usize,
) -> i32 {
    if out_count.is_null() {
        return E2EE_ERR_NULL_POINTER;
    }
    guard(|| {
        *out_count = 0;
        let group_id = borrow(group_id, group_id_len)?;
        *out_count = mls_handle::member_count(handle, group_id)?;
        Ok(())
    })
}

/// Writes the credential identities of the members currently in the group into
/// `out`.
///
/// Encoding: a big-endian `u32` count, then for every identity a big-endian
/// `u32` length followed by that many bytes. The identities are sorted.
///
/// Reading is a pure read, so a call that reports
/// `E2EE_ERR_BUFFER_TOO_SMALL` may be retried with a larger buffer and
/// produces the same bytes. On that failure `*out_len` receives the required
/// length. The bytes are membership metadata every member already sees; they
/// carry no key material.
///
/// # Safety
///
/// `group_id` must point to `group_id_len` readable bytes, `out` must point
/// to `out_cap` writable bytes and `out_len` must be a valid writable
/// pointer.
#[cfg(not(target_arch = "wasm32"))]
#[no_mangle]
pub unsafe extern "C" fn e2ee_core_mls_member_identities(
    handle: u64,
    group_id: *const u8,
    group_id_len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if out.is_null() || out_len.is_null() {
        return E2EE_ERR_NULL_POINTER;
    }
    guard(|| {
        *out_len = 0;
        let group_id = borrow(group_id, group_id_len)?;
        let encoded = mls_handle::member_identities(handle, group_id)?;
        let required = encoded.len();
        if out_cap < required {
            *out_len = required;
            return Err(Error::BufferTooSmall);
        }
        slice::from_raw_parts_mut(out, out_cap)[..required].copy_from_slice(&encoded);
        *out_len = required;
        Ok(())
    })
}

/// Writes the ids of the groups `handle` currently holds state for into
/// `out`.
///
/// Encoding: a big-endian `u32` count, then for every group id a big-endian
/// `u32` length followed by that many bytes. The ids are sorted.
///
/// Reading is a pure read, so a call that reports
/// `E2EE_ERR_BUFFER_TOO_SMALL` may be retried with a larger buffer and
/// produces the same bytes. On that failure `*out_len` receives the required
/// length. The bytes carry no key material.
///
/// # Safety
///
/// `out` must point to `out_cap` writable bytes and `out_len` must be a
/// valid writable pointer.
#[cfg(not(target_arch = "wasm32"))]
#[no_mangle]
pub unsafe extern "C" fn e2ee_core_mls_group_ids(
    handle: u64,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if out.is_null() || out_len.is_null() {
        return E2EE_ERR_NULL_POINTER;
    }
    guard(|| {
        *out_len = 0;
        let encoded = mls_handle::group_ids(handle)?;
        let required = encoded.len();
        if out_cap < required {
            *out_len = required;
            return Err(Error::BufferTooSmall);
        }
        slice::from_raw_parts_mut(out, out_cap)[..required].copy_from_slice(&encoded);
        *out_len = required;
        Ok(())
    })
}
