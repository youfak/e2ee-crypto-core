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
