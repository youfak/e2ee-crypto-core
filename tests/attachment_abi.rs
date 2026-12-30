//! C ABI tests for the attachment container (AGENTS.md section 16).
//!
//! The boundary rules that matter here are the same ones the AEAD entry
//! points follow: caller-owned buffers, a required length reported when the
//! buffer is too small, and an output buffer that is wiped when opening fails.

use e2ee_crypto_core::attachment::sealed_len;
use e2ee_crypto_core::error::{
    E2EE_ERR_AEAD_FAILURE, E2EE_ERR_BUFFER_TOO_SMALL, E2EE_ERR_INVALID_CHUNK_SIZE,
    E2EE_ERR_INVALID_FORMAT, E2EE_ERR_INVALID_KEY_LEN, E2EE_ERR_NULL_POINTER, E2EE_ERR_OK,
};
use e2ee_crypto_core::ffi::{
    e2ee_core_attachment_key_generate, e2ee_core_attachment_open, e2ee_core_attachment_seal,
};
use e2ee_crypto_core::{ATTACHMENT_HEADER_LEN, ATTACHMENT_KEY_LEN, ATTACHMENT_MAX_CHUNK_SIZE};

const CHUNK: usize = 64;
const AAD: &[u8] = b"conversation=s1;sender=u1;attachment=a1";

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

#[test]
fn key_generate_writes_a_fresh_key() {
    let mut first = [0u8; ATTACHMENT_KEY_LEN];
    let mut second = [0u8; ATTACHMENT_KEY_LEN];
    // SAFETY: both buffers are valid for 32 writable bytes.
    unsafe {
        assert_eq!(
            e2ee_core_attachment_key_generate(first.as_mut_ptr(), first.len()),
            E2EE_ERR_OK
        );
        assert_eq!(
            e2ee_core_attachment_key_generate(second.as_mut_ptr(), second.len()),
            E2EE_ERR_OK
        );
    }
    assert_ne!(first, second, "two generated keys must differ");
    assert_ne!(
        first, [0u8; ATTACHMENT_KEY_LEN],
        "a generated key must not be all zero"
    );

    // A buffer that is too small writes nothing and reports the failure.
    let mut small = [0xAAu8; 31];
    // SAFETY: `small` is valid for 31 writable bytes.
    let status = unsafe { e2ee_core_attachment_key_generate(small.as_mut_ptr(), small.len()) };
    assert_eq!(status, E2EE_ERR_BUFFER_TOO_SMALL);
    assert!(small.iter().all(|b| *b == 0xAA), "nothing may be written");

    // SAFETY: a null pointer is rejected before any write.
    assert_eq!(
        unsafe { e2ee_core_attachment_key_generate(core::ptr::null_mut(), 32) },
        E2EE_ERR_NULL_POINTER
    );
}

#[test]
fn seal_and_open_roundtrip_through_the_abi() {
    let key = [7u8; ATTACHMENT_KEY_LEN];
    let plaintext = pattern(3 * CHUNK + 11);
    let required = sealed_len(plaintext.len(), CHUNK).expect("sealed_len");
    let mut container = vec![0u8; required];
    let mut container_len = 0usize;
    // SAFETY: every pointer is valid for the stated length.
    let status = unsafe {
        e2ee_core_attachment_seal(
            key.as_ptr(),
            key.len(),
            AAD.as_ptr(),
            AAD.len(),
            plaintext.as_ptr(),
            plaintext.len(),
            CHUNK,
            container.as_mut_ptr(),
            container.len(),
            &mut container_len,
        )
    };
    assert_eq!(status, E2EE_ERR_OK);
    assert_eq!(container_len, required);

    let mut back = vec![0u8; plaintext.len()];
    let mut back_len = 0usize;
    // SAFETY: every pointer is valid for the stated length.
    let status = unsafe {
        e2ee_core_attachment_open(
            key.as_ptr(),
            key.len(),
            AAD.as_ptr(),
            AAD.len(),
            container.as_ptr(),
            container_len,
            back.as_mut_ptr(),
            back.len(),
            &mut back_len,
        )
    };
    assert_eq!(status, E2EE_ERR_OK);
    assert_eq!(back_len, plaintext.len());
    assert_eq!(back, plaintext);
}

#[test]
fn a_small_buffer_reports_the_required_length() {
    let key = [9u8; ATTACHMENT_KEY_LEN];
    let plaintext = pattern(2 * CHUNK + 1);
    let required = sealed_len(plaintext.len(), CHUNK).expect("sealed_len");

    let mut small = vec![0u8; required - 1];
    let mut reported = 0usize;
    // SAFETY: every pointer is valid for the stated length.
    let status = unsafe {
        e2ee_core_attachment_seal(
            key.as_ptr(),
            key.len(),
            AAD.as_ptr(),
            AAD.len(),
            plaintext.as_ptr(),
            plaintext.len(),
            CHUNK,
            small.as_mut_ptr(),
            small.len(),
            &mut reported,
        )
    };
    assert_eq!(status, E2EE_ERR_BUFFER_TOO_SMALL);
    assert_eq!(
        reported, required,
        "the caller must be able to size its buffer"
    );

    let mut container = vec![0u8; required];
    let mut container_len = 0usize;
    // SAFETY: every pointer is valid for the stated length.
    unsafe {
        assert_eq!(
            e2ee_core_attachment_seal(
                key.as_ptr(),
                key.len(),
                AAD.as_ptr(),
                AAD.len(),
                plaintext.as_ptr(),
                plaintext.len(),
                CHUNK,
                container.as_mut_ptr(),
                container.len(),
                &mut container_len,
            ),
            E2EE_ERR_OK
        );
    }

    let mut out = vec![0u8; plaintext.len() - 1];
    let mut out_len = 0usize;
    // SAFETY: every pointer is valid for the stated length.
    let status = unsafe {
        e2ee_core_attachment_open(
            key.as_ptr(),
            key.len(),
            AAD.as_ptr(),
            AAD.len(),
            container.as_ptr(),
            container_len,
            out.as_mut_ptr(),
            out.len(),
            &mut out_len,
        )
    };
    assert_eq!(status, E2EE_ERR_BUFFER_TOO_SMALL);
    assert_eq!(out_len, plaintext.len());
}

#[test]
fn a_failed_open_wipes_the_output_buffer() {
    let key = [11u8; ATTACHMENT_KEY_LEN];
    let plaintext = pattern(2 * CHUNK + 5);
    let required = sealed_len(plaintext.len(), CHUNK).expect("sealed_len");
    let mut container = vec![0u8; required];
    let mut container_len = 0usize;
    // SAFETY: every pointer is valid for the stated length.
    unsafe {
        assert_eq!(
            e2ee_core_attachment_seal(
                key.as_ptr(),
                key.len(),
                AAD.as_ptr(),
                AAD.len(),
                plaintext.as_ptr(),
                plaintext.len(),
                CHUNK,
                container.as_mut_ptr(),
                container.len(),
                &mut container_len,
            ),
            E2EE_ERR_OK
        );
    }
    container[ATTACHMENT_HEADER_LEN] ^= 0xff;

    let mut out = vec![0xAAu8; plaintext.len()];
    let mut out_len = 0usize;
    // SAFETY: every pointer is valid for the stated length.
    let status = unsafe {
        e2ee_core_attachment_open(
            key.as_ptr(),
            key.len(),
            AAD.as_ptr(),
            AAD.len(),
            container.as_ptr(),
            container_len,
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

#[test]
fn the_abi_rejects_bad_arguments() {
    let key = [13u8; ATTACHMENT_KEY_LEN];
    let plaintext = b"body";
    let mut out = vec![0u8; 128];
    let mut out_len = 0usize;

    // SAFETY: pointers are valid; the lengths and the chunk size are
    // intentionally wrong.
    unsafe {
        assert_eq!(
            e2ee_core_attachment_seal(
                key.as_ptr(),
                31,
                AAD.as_ptr(),
                AAD.len(),
                plaintext.as_ptr(),
                plaintext.len(),
                CHUNK,
                out.as_mut_ptr(),
                out.len(),
                &mut out_len,
            ),
            E2EE_ERR_INVALID_KEY_LEN
        );
        assert_eq!(
            e2ee_core_attachment_seal(
                key.as_ptr(),
                key.len(),
                AAD.as_ptr(),
                AAD.len(),
                plaintext.as_ptr(),
                plaintext.len(),
                0,
                out.as_mut_ptr(),
                out.len(),
                &mut out_len,
            ),
            E2EE_ERR_INVALID_CHUNK_SIZE
        );
        assert_eq!(
            e2ee_core_attachment_seal(
                key.as_ptr(),
                key.len(),
                AAD.as_ptr(),
                AAD.len(),
                plaintext.as_ptr(),
                plaintext.len(),
                ATTACHMENT_MAX_CHUNK_SIZE + 1,
                out.as_mut_ptr(),
                out.len(),
                &mut out_len,
            ),
            E2EE_ERR_INVALID_CHUNK_SIZE
        );
        assert_eq!(
            e2ee_core_attachment_seal(
                key.as_ptr(),
                key.len(),
                AAD.as_ptr(),
                AAD.len(),
                plaintext.as_ptr(),
                plaintext.len(),
                CHUNK,
                core::ptr::null_mut(),
                0,
                &mut out_len,
            ),
            E2EE_ERR_NULL_POINTER
        );
        assert_eq!(
            e2ee_core_attachment_open(
                key.as_ptr(),
                key.len(),
                AAD.as_ptr(),
                AAD.len(),
                b"not a container".as_ptr(),
                15,
                out.as_mut_ptr(),
                out.len(),
                &mut out_len,
            ),
            E2EE_ERR_INVALID_FORMAT
        );
    }
}
