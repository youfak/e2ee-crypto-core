//! Tests for the C ABI: status codes, buffer ownership and the failure modes
//! that a host can trigger from outside.

use e2ee_crypto_core::error::{
    E2EE_ERR_AEAD_FAILURE, E2EE_ERR_BUFFER_TOO_SMALL, E2EE_ERR_INVALID_KEY_LEN,
    E2EE_ERR_INVALID_NONCE_LEN, E2EE_ERR_NULL_POINTER, E2EE_ERR_OK,
};
use e2ee_crypto_core::ffi::{
    e2ee_core_abi_version, e2ee_core_aead_open, e2ee_core_aead_seal, e2ee_core_alloc,
    e2ee_core_dealloc, e2ee_core_version,
};
use e2ee_crypto_core::ABI_VERSION;

#[test]
fn abi_version_is_reported() {
    assert_eq!(e2ee_core_abi_version(), ABI_VERSION);
    assert_eq!(ABI_VERSION, 1);
}

#[test]
fn version_is_written_without_nul() {
    let mut buf = [0u8; 64];
    // SAFETY: `buf` is valid for `buf.len()` writable bytes.
    let n = unsafe { e2ee_core_version(buf.as_mut_ptr(), buf.len()) };
    assert!(n > 0, "version length must be positive");
    let written = &buf[..n as usize];
    assert_eq!(written, e2ee_crypto_core::VERSION.as_bytes());
}

#[test]
fn version_rejects_small_buffer_and_null() {
    let mut buf = [0u8; 1];
    // SAFETY: `buf` is valid for 1 writable byte, which is intentionally too
    // small, and a null pointer is rejected before any write happens.
    unsafe {
        assert_eq!(
            e2ee_core_version(buf.as_mut_ptr(), buf.len()),
            E2EE_ERR_BUFFER_TOO_SMALL
        );
        assert_eq!(
            e2ee_core_version(core::ptr::null_mut(), 64),
            E2EE_ERR_NULL_POINTER
        );
    }
}

#[test]
fn alloc_and_dealloc_roundtrip() {
    for len in [0usize, 1, 17, 4096] {
        let ptr = e2ee_core_alloc(len);
        assert!(!ptr.is_null(), "alloc({len}) must never return null");
        if len > 0 {
            // SAFETY: `ptr` came from `e2ee_core_alloc(len)`.
            unsafe { core::ptr::write_bytes(ptr, 0xab, len) };
        }
        // SAFETY: `ptr` and `len` are the pair returned by `e2ee_core_alloc`.
        unsafe { e2ee_core_dealloc(ptr, len) };
    }
}

#[test]
fn seal_and_open_through_the_abi() {
    let key = [11u8; 32];
    let nonce = [22u8; 12];
    let aad = b"conversation";
    let plaintext = b"message body";

    let mut out = vec![0u8; plaintext.len() + 16];
    let mut out_len = 0usize;
    // SAFETY: every pointer is valid for the stated length.
    let status = unsafe {
        e2ee_core_aead_seal(
            key.as_ptr(),
            key.len(),
            nonce.as_ptr(),
            nonce.len(),
            aad.as_ptr(),
            aad.len(),
            plaintext.as_ptr(),
            plaintext.len(),
            out.as_mut_ptr(),
            out.len(),
            &mut out_len,
        )
    };
    assert_eq!(status, E2EE_ERR_OK);
    assert_eq!(out_len, plaintext.len() + 16);
    out.truncate(out_len);

    let mut back = vec![0u8; plaintext.len()];
    let mut back_len = 0usize;
    // SAFETY: every pointer is valid for the stated length.
    let status = unsafe {
        e2ee_core_aead_open(
            key.as_ptr(),
            key.len(),
            nonce.as_ptr(),
            nonce.len(),
            aad.as_ptr(),
            aad.len(),
            out.as_ptr(),
            out.len(),
            back.as_mut_ptr(),
            back.len(),
            &mut back_len,
        )
    };
    assert_eq!(status, E2EE_ERR_OK);
    assert_eq!(back_len, plaintext.len());
    back.truncate(back_len);
    assert_eq!(back, plaintext.to_vec());
}

#[test]
fn abi_rejects_bad_lengths_and_nulls() {
    let key = [0u8; 32];
    let nonce = [0u8; 12];
    let mut out = [0u8; 64];
    let mut out_len = 0usize;

    // SAFETY: pointers are valid; the lengths are intentionally wrong.
    unsafe {
        assert_eq!(
            e2ee_core_aead_seal(
                key.as_ptr(),
                31,
                nonce.as_ptr(),
                nonce.len(),
                core::ptr::null(),
                0,
                b"x".as_ptr(),
                1,
                out.as_mut_ptr(),
                out.len(),
                &mut out_len,
            ),
            E2EE_ERR_INVALID_KEY_LEN
        );
        assert_eq!(
            e2ee_core_aead_seal(
                key.as_ptr(),
                key.len(),
                nonce.as_ptr(),
                11,
                core::ptr::null(),
                0,
                b"x".as_ptr(),
                1,
                out.as_mut_ptr(),
                out.len(),
                &mut out_len,
            ),
            E2EE_ERR_INVALID_NONCE_LEN
        );
        assert_eq!(
            e2ee_core_aead_seal(
                core::ptr::null(),
                32,
                nonce.as_ptr(),
                nonce.len(),
                core::ptr::null(),
                0,
                b"x".as_ptr(),
                1,
                out.as_mut_ptr(),
                out.len(),
                &mut out_len,
            ),
            E2EE_ERR_NULL_POINTER
        );
        assert_eq!(
            e2ee_core_aead_seal(
                key.as_ptr(),
                key.len(),
                nonce.as_ptr(),
                nonce.len(),
                core::ptr::null(),
                0,
                b"x".as_ptr(),
                1,
                out.as_mut_ptr(),
                1,
                &mut out_len,
            ),
            E2EE_ERR_BUFFER_TOO_SMALL
        );
    }
}

#[test]
fn failed_open_wipes_the_output_buffer() {
    let key = [13u8; 32];
    let nonce = [14u8; 12];
    let plaintext = b"secret plaintext";
    let mut ct = vec![0u8; plaintext.len() + 16];
    let mut ct_len = 0usize;
    // SAFETY: valid pointers and lengths.
    unsafe {
        assert_eq!(
            e2ee_core_aead_seal(
                key.as_ptr(),
                key.len(),
                nonce.as_ptr(),
                nonce.len(),
                core::ptr::null(),
                0,
                plaintext.as_ptr(),
                plaintext.len(),
                ct.as_mut_ptr(),
                ct.len(),
                &mut ct_len,
            ),
            E2EE_ERR_OK
        );
    }
    ct.truncate(ct_len);
    ct[0] ^= 0xff;

    let mut out = vec![0xAAu8; plaintext.len()];
    let mut out_len = 0usize;
    // SAFETY: valid pointers and lengths.
    let status = unsafe {
        e2ee_core_aead_open(
            key.as_ptr(),
            key.len(),
            nonce.as_ptr(),
            nonce.len(),
            core::ptr::null(),
            0,
            ct.as_ptr(),
            ct.len(),
            out.as_mut_ptr(),
            out.len(),
            &mut out_len,
        )
    };
    assert_eq!(status, E2EE_ERR_AEAD_FAILURE);
    assert_eq!(out_len, 0);
    assert!(
        out.iter().all(|b| *b == 0),
        "a failed open must not leave a partial plaintext behind"
    );
}
