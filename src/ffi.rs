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
//! A panic must never unwind into Go or into a wasm host. Every entry point
//! that runs Rust logic wraps it, and reports [`E2EE_ERR_PANIC`] instead.
//!
//! # Secrets
//!
//! No entry point logs, formats or returns key material, plaintext or
//! ciphertext. Failures are reported as status codes only.

use core::ffi::c_void;
use core::slice;

use crate::aead::{self, AEAD_KEY_LEN, AEAD_NONCE_LEN, AEAD_TAG_LEN};
use crate::attachment;
use crate::ed25519;
use crate::error::{Error, E2EE_ERR_BUFFER_TOO_SMALL, E2EE_ERR_NULL_POINTER, E2EE_ERR_OK};
// Only the native guard can report a caught panic; on wasm32-unknown-unknown
// unwinding is unavailable and a panic aborts the instance instead.
#[cfg(not(target_arch = "wasm32"))]
use crate::error::E2EE_ERR_PANIC;
use crate::rng;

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
