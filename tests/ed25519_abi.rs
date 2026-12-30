//! Tests for the Ed25519 C ABI: official vectors, handle rules, buffer
//! ownership and the failure modes a host can trigger from outside.

use e2ee_crypto_core::error::{
    E2EE_ERR_BUFFER_TOO_SMALL, E2EE_ERR_INVALID_HANDLE, E2EE_ERR_INVALID_PUBLIC_KEY_LEN,
    E2EE_ERR_INVALID_SEED_LEN, E2EE_ERR_INVALID_SIGNATURE_LEN, E2EE_ERR_NULL_POINTER, E2EE_ERR_OK,
    E2EE_ERR_SIGNATURE_INVALID,
};
use e2ee_crypto_core::ffi::{
    e2ee_core_ed25519_export_seed, e2ee_core_ed25519_key_from_seed, e2ee_core_ed25519_key_release,
    e2ee_core_ed25519_keygen, e2ee_core_ed25519_public_key, e2ee_core_ed25519_sign,
    e2ee_core_ed25519_verify, e2ee_core_wipe,
};

fn hex(s: &str) -> Vec<u8> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    assert_eq!(clean.len() % 2, 0, "hex input must have an even length");
    (0..clean.len() / 2)
        .map(|i| u8::from_str_radix(&clean[2 * i..2 * i + 2], 16).expect("valid hex"))
        .collect()
}

/// One RFC 8032 vector: seed, public key, message, signature.
type Vector = (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>);

/// RFC 8032 section 7.1 test vectors.
fn rfc8032_vectors() -> Vec<Vector> {
    vec![
        (
            hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"),
            hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"),
            Vec::new(),
            hex(
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e0652249015
                 55fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            ),
        ),
        (
            hex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"),
            hex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"),
            hex("72"),
            hex(
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da
                 085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
            ),
        ),
        (
            hex("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7"),
            hex("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025"),
            hex("af82"),
            hex(
                "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac
                 18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
            ),
        ),
    ]
}

fn key_from_seed(seed: &[u8]) -> u64 {
    let mut handle = 0u64;
    // SAFETY: `seed` is valid for `seed.len()` bytes and `handle` is writable.
    let status = unsafe { e2ee_core_ed25519_key_from_seed(seed.as_ptr(), seed.len(), &mut handle) };
    assert_eq!(status, E2EE_ERR_OK);
    assert!(handle > 0, "a handle is never zero");
    handle
}

fn keygen() -> u64 {
    let mut handle = 0u64;
    // SAFETY: `handle` is a valid writable pointer.
    let status = unsafe { e2ee_core_ed25519_keygen(&mut handle) };
    assert_eq!(status, E2EE_ERR_OK);
    assert!(handle > 0, "a handle is never zero");
    handle
}

fn public_key(handle: u64) -> Vec<u8> {
    let mut out = vec![0u8; 64];
    let mut out_len = 0usize;
    // SAFETY: `out` is valid for 64 writable bytes and `out_len` is writable.
    let status =
        unsafe { e2ee_core_ed25519_public_key(handle, out.as_mut_ptr(), out.len(), &mut out_len) };
    assert_eq!(status, E2EE_ERR_OK);
    out.truncate(out_len);
    out
}

fn sign(handle: u64, message: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; 64];
    let mut out_len = 0usize;
    // SAFETY: every pointer is valid for the stated length.
    let status = unsafe {
        e2ee_core_ed25519_sign(
            handle,
            message.as_ptr(),
            message.len(),
            out.as_mut_ptr(),
            out.len(),
            &mut out_len,
        )
    };
    assert_eq!(status, E2EE_ERR_OK);
    out.truncate(out_len);
    out
}

fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> i32 {
    // SAFETY: every pointer is valid for the stated length.
    unsafe {
        e2ee_core_ed25519_verify(
            public_key.as_ptr(),
            public_key.len(),
            message.as_ptr(),
            message.len(),
            signature.as_ptr(),
            signature.len(),
        )
    }
}

#[test]
fn rfc8032_vectors_sign_and_verify_through_the_abi() {
    for (seed, expected_public, message, expected_signature) in rfc8032_vectors() {
        let handle = key_from_seed(&seed);
        assert_eq!(public_key(handle), expected_public);
        let signature = sign(handle, &message);
        assert_eq!(signature, expected_signature, "Ed25519 is deterministic");
        assert_eq!(verify(&expected_public, &message, &signature), E2EE_ERR_OK);
        assert_eq!(e2ee_core_ed25519_key_release(handle), E2EE_ERR_OK);
    }
}

#[test]
fn keygen_never_repeats_a_handle_or_a_public_key() {
    let mut handles = Vec::new();
    let mut keys = Vec::new();
    for _ in 0..8 {
        let handle = keygen();
        handles.push(handle);
        keys.push(public_key(handle));
    }

    let mut sorted = handles.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted.len(), handles.len(), "handles must be unique");

    for (i, key) in keys.iter().enumerate() {
        for other in keys.iter().skip(i + 1) {
            assert_ne!(key, other, "two generated keys must differ");
        }
    }

    for handle in handles {
        assert_eq!(e2ee_core_ed25519_key_release(handle), E2EE_ERR_OK);
    }
}

#[test]
fn a_released_handle_is_rejected_and_never_reused() {
    let released = key_from_seed(&[7u8; 32]);
    assert_eq!(e2ee_core_ed25519_key_release(released), E2EE_ERR_OK);
    assert_eq!(
        e2ee_core_ed25519_key_release(released),
        E2EE_ERR_INVALID_HANDLE,
        "releasing twice must fail instead of touching memory"
    );

    for _ in 0..4 {
        let handle = keygen();
        assert!(
            handle > released,
            "handles must grow monotonically so a stale handle never addresses a new key"
        );
        assert_eq!(e2ee_core_ed25519_key_release(handle), E2EE_ERR_OK);
    }

    let mut out = [0xAAu8; 64];
    let mut out_len = 0usize;
    // SAFETY: `out` is valid for 64 writable bytes and `out_len` is writable.
    unsafe {
        assert_eq!(
            e2ee_core_ed25519_public_key(released, out.as_mut_ptr(), out.len(), &mut out_len),
            E2EE_ERR_INVALID_HANDLE
        );
        assert_eq!(
            e2ee_core_ed25519_sign(
                released,
                b"m".as_ptr(),
                1,
                out.as_mut_ptr(),
                out.len(),
                &mut out_len
            ),
            E2EE_ERR_INVALID_HANDLE
        );
        assert_eq!(
            e2ee_core_ed25519_export_seed(released, out.as_mut_ptr(), out.len(), &mut out_len),
            E2EE_ERR_INVALID_HANDLE
        );
    }
    assert_eq!(out_len, 0, "a failed call must report no output");
    assert!(
        out.iter().all(|b| *b == 0xAA),
        "a failed call must not write into the output buffer"
    );
}

#[test]
fn wrong_lengths_and_null_pointers_are_rejected() {
    let seed = [3u8; 32];
    let mut handle = 0u64;

    // SAFETY: the lengths and pointers below are deliberately wrong, and every
    // function rejects them before reading or writing anything.
    unsafe {
        assert_eq!(
            e2ee_core_ed25519_key_from_seed(seed.as_ptr(), 31, &mut handle),
            E2EE_ERR_INVALID_SEED_LEN
        );
        assert_eq!(
            e2ee_core_ed25519_key_from_seed(core::ptr::null(), 32, &mut handle),
            E2EE_ERR_NULL_POINTER
        );
        assert_eq!(
            e2ee_core_ed25519_key_from_seed(seed.as_ptr(), seed.len(), core::ptr::null_mut()),
            E2EE_ERR_NULL_POINTER
        );
        assert_eq!(
            e2ee_core_ed25519_keygen(core::ptr::null_mut()),
            E2EE_ERR_NULL_POINTER
        );
    }

    let handle = key_from_seed(&seed);
    let mut out = [0u8; 64];
    let mut out_len = 0usize;
    // SAFETY: `out` is valid for 64 bytes; the capacities passed below are
    // smaller than what the results need.
    unsafe {
        assert_eq!(
            e2ee_core_ed25519_public_key(handle, out.as_mut_ptr(), 31, &mut out_len),
            E2EE_ERR_BUFFER_TOO_SMALL
        );
        assert_eq!(
            e2ee_core_ed25519_sign(handle, b"m".as_ptr(), 1, out.as_mut_ptr(), 63, &mut out_len),
            E2EE_ERR_BUFFER_TOO_SMALL
        );
        assert_eq!(
            e2ee_core_ed25519_export_seed(handle, out.as_mut_ptr(), 31, &mut out_len),
            E2EE_ERR_BUFFER_TOO_SMALL
        );
        assert_eq!(
            e2ee_core_ed25519_public_key(handle, core::ptr::null_mut(), 32, &mut out_len),
            E2EE_ERR_NULL_POINTER
        );
        assert_eq!(
            e2ee_core_ed25519_sign(
                handle,
                b"m".as_ptr(),
                1,
                core::ptr::null_mut(),
                64,
                &mut out_len
            ),
            E2EE_ERR_NULL_POINTER
        );
        assert_eq!(
            e2ee_core_ed25519_export_seed(handle, core::ptr::null_mut(), 32, &mut out_len),
            E2EE_ERR_NULL_POINTER
        );
    }
    assert_eq!(out_len, 0);
    assert_eq!(e2ee_core_ed25519_key_release(handle), E2EE_ERR_OK);
}

#[test]
fn verification_rejects_bad_lengths_and_every_kind_of_tampering() {
    let handle = key_from_seed(&[9u8; 32]);
    let public = public_key(handle);
    let message = b"device.register";
    let signature = sign(handle, message);
    assert_eq!(verify(&public, message, &signature), E2EE_ERR_OK);

    assert_eq!(
        verify(&public[..31], message, &signature),
        E2EE_ERR_INVALID_PUBLIC_KEY_LEN
    );
    assert_eq!(
        verify(&public, message, &signature[..63]),
        E2EE_ERR_INVALID_SIGNATURE_LEN
    );

    let mut tampered_message = message.to_vec();
    tampered_message[0] ^= 0x01;
    assert_eq!(
        verify(&public, &tampered_message, &signature),
        E2EE_ERR_SIGNATURE_INVALID
    );

    let mut tampered_signature = signature.clone();
    tampered_signature[0] ^= 0x01;
    assert_eq!(
        verify(&public, message, &tampered_signature),
        E2EE_ERR_SIGNATURE_INVALID
    );

    let mut substituted_key = public.clone();
    substituted_key[0] ^= 0x01;
    assert_eq!(
        verify(&substituted_key, message, &signature),
        E2EE_ERR_SIGNATURE_INVALID
    );

    // A public key that is not a usable curve point is refused the same way, so
    // a forger learns nothing about how far it got.
    assert_eq!(
        verify(&[0xffu8; 32], message, &signature),
        E2EE_ERR_SIGNATURE_INVALID
    );

    let other = key_from_seed(&[10u8; 32]);
    let other_signature = sign(other, message);
    assert_eq!(
        verify(&public, message, &other_signature),
        E2EE_ERR_SIGNATURE_INVALID
    );

    assert_eq!(e2ee_core_ed25519_key_release(handle), E2EE_ERR_OK);
    assert_eq!(e2ee_core_ed25519_key_release(other), E2EE_ERR_OK);
}

#[test]
fn export_seed_round_trips_and_wipe_clears_the_buffer() {
    let seed = [0x5Au8; 32];
    let handle = key_from_seed(&seed);
    let original_public = public_key(handle);

    let mut out = [0u8; 32];
    let mut out_len = 0usize;
    // SAFETY: `out` is valid for 32 writable bytes and `out_len` is writable.
    let status =
        unsafe { e2ee_core_ed25519_export_seed(handle, out.as_mut_ptr(), out.len(), &mut out_len) };
    assert_eq!(status, E2EE_ERR_OK);
    assert_eq!(out_len, 32);
    assert_eq!(out, seed);
    assert_eq!(e2ee_core_ed25519_key_release(handle), E2EE_ERR_OK);

    // A restart that reads the seed back from protected storage must recover
    // the same identity, not a new one.
    let restored = key_from_seed(&out);
    assert_eq!(public_key(restored), original_public);

    // SAFETY: `out` is valid for 32 writable bytes; null and zero length are
    // ignored exactly like e2ee_core_dealloc.
    unsafe {
        e2ee_core_wipe(out.as_mut_ptr(), out.len());
        e2ee_core_wipe(core::ptr::null_mut(), 32);
        e2ee_core_wipe(out.as_mut_ptr(), 0);
    }
    assert!(
        out.iter().all(|b| *b == 0),
        "wipe must leave no seed behind in the caller buffer"
    );
    assert_eq!(e2ee_core_ed25519_key_release(restored), E2EE_ERR_OK);
}

#[test]
fn one_handle_serves_concurrent_signers() {
    let handle = key_from_seed(&[0x21u8; 32]);
    let public = public_key(handle);
    let message = b"concurrent";
    let expected = sign(handle, message);

    let threads: Vec<_> = (0..8)
        .map(|_| {
            std::thread::spawn(move || {
                let mut out = [0u8; 64];
                let mut out_len = 0usize;
                // SAFETY: `out` is valid for 64 writable bytes and `out_len`
                // is writable; the message is a static byte string.
                let status = unsafe {
                    e2ee_core_ed25519_sign(
                        handle,
                        message.as_ptr(),
                        message.len(),
                        out.as_mut_ptr(),
                        out.len(),
                        &mut out_len,
                    )
                };
                assert_eq!(status, E2EE_ERR_OK);
                assert_eq!(out_len, 64);
                out.to_vec()
            })
        })
        .collect();

    for thread in threads {
        let signature = thread.join().expect("a signing thread must not panic");
        assert_eq!(signature, expected, "Ed25519 signing is deterministic");
        assert_eq!(verify(&public, message, &signature), E2EE_ERR_OK);
    }

    assert_eq!(e2ee_core_ed25519_key_release(handle), E2EE_ERR_OK);
}
