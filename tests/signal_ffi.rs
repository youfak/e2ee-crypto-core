//! C ABI tests for the Signal 1:1 session exports (native only).
//!
//! Every protocol operation here goes through `e2ee_core_signal_*` exactly the
//! way a Go cgo host would call it. No test bypasses the boundary.

#![cfg(not(target_arch = "wasm32"))]

use e2ee_crypto_core::error::{
    E2EE_ERR_BUFFER_TOO_SMALL, E2EE_ERR_INVALID_HANDLE, E2EE_ERR_NULL_POINTER, E2EE_ERR_OK,
    E2EE_ERR_SIGNAL_DECRYPTION_FAILED, E2EE_ERR_SIGNAL_INVALID_ADDRESS,
    E2EE_ERR_SIGNAL_INVALID_BUNDLE, E2EE_ERR_SIGNAL_INVALID_MESSAGE,
    E2EE_ERR_SIGNAL_INVALID_TIMESTAMP, E2EE_ERR_SIGNAL_SESSION_NOT_FOUND,
};
use e2ee_crypto_core::ffi::{
    e2ee_core_abi_version, e2ee_core_signal_bundle_identity, e2ee_core_signal_device_new,
    e2ee_core_signal_device_release, e2ee_core_signal_identity_public_key,
    e2ee_core_signal_open, e2ee_core_signal_pre_key_bundle_generate, e2ee_core_signal_seal,
    e2ee_core_signal_session_exists, e2ee_core_signal_session_initiate,
};
use e2ee_crypto_core::ABI_VERSION;

const NOW_MS: i64 = 1_790_000_000_000;
const BUNDLE_MAX_LEN: usize = 64 * 1024;

fn new_device(account: &str, device_id: u32) -> u64 {
    let mut handle = 0u64;
    let account = account.as_bytes();
    // SAFETY: the account slice is valid for its length and handle is writable.
    let status = unsafe {
        e2ee_core_signal_device_new(account.as_ptr(), account.len(), device_id, &mut handle)
    };
    assert_eq!(status, E2EE_ERR_OK, "device_new must succeed");
    assert!(handle > 0, "a handle is never zero");
    handle
}

fn release(handle: u64) -> i32 {
    // SAFETY: handle is an integer; no pointer is dereferenced.
    unsafe { e2ee_core_signal_device_release(handle) }
}

fn identity_public_key(handle: u64) -> Result<Vec<u8>, i32> {
    let mut out = vec![0u8; 64];
    let mut out_len = 0usize;
    // SAFETY: out is valid for out.len() writable bytes and out_len is writable.
    let status = unsafe {
        e2ee_core_signal_identity_public_key(handle, out.as_mut_ptr(), out.len(), &mut out_len)
    };
    if status != E2EE_ERR_OK {
        return Err(status);
    }
    out.truncate(out_len);
    Ok(out)
}

fn generate_bundle(handle: u64) -> Vec<u8> {
    let mut out = vec![0u8; 8 * 1024];
    let mut out_len = 0usize;
    // SAFETY: out is valid for out.len() writable bytes and out_len is writable.
    let status = unsafe {
        e2ee_core_signal_pre_key_bundle_generate(
            handle,
            NOW_MS,
            1,
            2,
            3,
            out.as_mut_ptr(),
            out.len(),
            &mut out_len,
        )
    };
    assert_eq!(status, E2EE_ERR_OK, "bundle generation must succeed");
    out.truncate(out_len);
    out
}

fn initiate(
    handle: u64,
    remote_account: &str,
    remote_device_id: u32,
    bundle: &[u8],
    now_ms: i64,
) -> i32 {
    // SAFETY: every pointer is valid for its stated length.
    unsafe {
        e2ee_core_signal_session_initiate(
            handle,
            remote_account.as_ptr(),
            remote_account.len(),
            remote_device_id,
            bundle.as_ptr(),
            bundle.len(),
            now_ms,
        )
    }
}

fn seal(
    handle: u64,
    remote_account: &str,
    remote_device_id: u32,
    plaintext: &[u8],
    now_ms: i64,
) -> Result<(u8, Vec<u8>), i32> {
    let mut out = vec![0u8; 8 * 1024];
    let mut out_len = 0usize;
    let mut kind = 0u8;
    // SAFETY: every pointer is valid for its stated length.
    let status = unsafe {
        e2ee_core_signal_seal(
            handle,
            remote_account.as_ptr(),
            remote_account.len(),
            remote_device_id,
            plaintext.as_ptr(),
            plaintext.len(),
            now_ms,
            out.as_mut_ptr(),
            out.len(),
            &mut out_len,
            &mut kind,
        )
    };
    if status != E2EE_ERR_OK {
        return Err(status);
    }
    out.truncate(out_len);
    Ok((kind, out))
}

fn open(
    handle: u64,
    remote_account: &str,
    remote_device_id: u32,
    kind: u8,
    ciphertext: &[u8],
) -> Result<Vec<u8>, i32> {
    let mut out = vec![0u8; 8 * 1024];
    let mut out_len = 0usize;
    // SAFETY: every pointer is valid for its stated length.
    let status = unsafe {
        e2ee_core_signal_open(
            handle,
            remote_account.as_ptr(),
            remote_account.len(),
            remote_device_id,
            kind,
            ciphertext.as_ptr(),
            ciphertext.len(),
            out.as_mut_ptr(),
            out.len(),
            &mut out_len,
        )
    };
    if status != E2EE_ERR_OK {
        return Err(status);
    }
    out.truncate(out_len);
    Ok(out)
}

#[test]
fn abi_version_remains_one() {
    assert_eq!(e2ee_core_abi_version(), 1);
    assert_eq!(ABI_VERSION, 1);
}

#[test]
fn two_devices_round_trip_through_the_signal_abi() {
    let alice = new_device("alice", 1);
    let bob = new_device("bob", 1);

    let alice_identity = identity_public_key(alice).expect("alice identity key");
    let bob_identity = identity_public_key(bob).expect("bob identity key");
    assert!(!alice_identity.is_empty());
    assert_ne!(alice_identity, bob_identity, "identity keys must differ");

    // Alice publishes a pre-key bundle; Bob initiates a session from it.
    let bundle = generate_bundle(alice);
    assert_eq!(bundle.first(), Some(&1u8), "bundle version is 1");
    assert_eq!(initiate(bob, "alice", 1, &bundle, NOW_MS), E2EE_ERR_OK);

    // Bob's first message is a PreKey message; Alice opens it.
    let plaintext = b"hello from bob to alice";
    let (kind, ciphertext) = seal(bob, "alice", 1, plaintext, NOW_MS).expect("bob seal");
    assert_eq!(kind, 1, "first message must be PreKey");
    let opened = open(alice, "bob", 1, kind, &ciphertext).expect("alice open");
    assert_eq!(opened, plaintext);

    // Alice replies on the established session with a Whisper message.
    let reply = b"reply from alice to bob";
    let (reply_kind, reply_ciphertext) = seal(alice, "bob", 1, reply, NOW_MS).expect("alice seal");
    assert_eq!(reply_kind, 2, "reply must be Whisper");
    let opened_reply = open(bob, "alice", 1, reply_kind, &reply_ciphertext).expect("bob open");
    assert_eq!(opened_reply, reply);

    assert_eq!(release(alice), E2EE_ERR_OK);
    assert_eq!(release(bob), E2EE_ERR_OK);
}

#[test]
fn tampered_ciphertext_fails_and_wipes_the_output_buffer() {
    let alice = new_device("alice", 1);
    let bob = new_device("bob", 1);
    let bundle = generate_bundle(alice);
    assert_eq!(initiate(bob, "alice", 1, &bundle, NOW_MS), E2EE_ERR_OK);

    let marker = b"sensitive-plaintext-marker";
    let (kind, ciphertext) = seal(bob, "alice", 1, marker, NOW_MS).expect("bob seal");
    let mut tampered = ciphertext.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;

    let mut out = vec![0xAAu8; ciphertext.len()];
    let mut out_len = 999usize;
    // SAFETY: every pointer is valid for its stated length.
    let status = unsafe {
        e2ee_core_signal_open(
            alice,
            b"bob".as_ptr(),
            3,
            1,
            kind,
            tampered.as_ptr(),
            tampered.len(),
            out.as_mut_ptr(),
            out.len(),
            &mut out_len,
        )
    };
    assert_eq!(status, E2EE_ERR_SIGNAL_DECRYPTION_FAILED);
    assert_eq!(out_len, 0, "a failed open must report no output");
    assert!(
        out.iter().all(|byte| *byte == 0),
        "a failed open must leave the output buffer wiped"
    );

    // The failed attempt must not consume the untampered message.
    let opened = open(alice, "bob", 1, kind, &ciphertext).expect("untampered open");
    assert_eq!(opened, marker);

    assert_eq!(release(alice), E2EE_ERR_OK);
    assert_eq!(release(bob), E2EE_ERR_OK);
}

#[test]
fn invalid_message_kind_is_rejected_and_buffer_wiped() {
    let alice = new_device("alice", 1);
    for kind in [0u8, 3u8, 255u8] {
        let mut out = vec![0x55u8; 32];
        let mut out_len = 777usize;
        // SAFETY: every pointer is valid for its stated length.
        let status = unsafe {
            e2ee_core_signal_open(
                alice,
                b"bob".as_ptr(),
                3,
                1,
                kind,
                b"ciphertext".as_ptr(),
                10,
                out.as_mut_ptr(),
                out.len(),
                &mut out_len,
            )
        };
        assert_eq!(status, E2EE_ERR_SIGNAL_INVALID_MESSAGE);
        assert_eq!(out_len, 0);
        assert!(
            out.iter().all(|byte| *byte == 0),
            "invalid kind must leave the output buffer wiped"
        );
    }
    assert_eq!(release(alice), E2EE_ERR_OK);
}

#[test]
fn unknown_and_released_handles_are_rejected() {
    let mut out = [0xAAu8; 64];
    let mut out_len = 123usize;
    // SAFETY: out is valid for out.len() writable bytes and out_len is writable.
    assert_eq!(
        unsafe {
            e2ee_core_signal_identity_public_key(0, out.as_mut_ptr(), out.len(), &mut out_len)
        },
        E2EE_ERR_INVALID_HANDLE
    );
    assert_eq!(out_len, 0, "nothing is reported for an unknown handle");
    assert_eq!(release(0), E2EE_ERR_INVALID_HANDLE);
    assert_eq!(release(u64::MAX), E2EE_ERR_INVALID_HANDLE);

    let alice = new_device("alice", 1);
    assert_eq!(release(alice), E2EE_ERR_OK);
    assert_eq!(release(alice), E2EE_ERR_INVALID_HANDLE);

    out_len = 123;
    // SAFETY: out is valid for out.len() writable bytes and out_len is writable.
    assert_eq!(
        unsafe {
            e2ee_core_signal_identity_public_key(alice, out.as_mut_ptr(), out.len(), &mut out_len)
        },
        E2EE_ERR_INVALID_HANDLE
    );
    assert_eq!(out_len, 0);

    let start = new_device("alice", 1);
    assert!(start > alice, "handles are never reused");
    assert_eq!(release(start), E2EE_ERR_OK);
}

#[test]
fn invalid_device_ids_are_rejected() {
    for device_id in [0u32, 128u32, u32::MAX] {
        let mut handle = 0u64;
        // SAFETY: the account slice is valid and handle is writable.
        let status =
            unsafe { e2ee_core_signal_device_new(b"alice".as_ptr(), 5, device_id, &mut handle) };
        assert_eq!(status, E2EE_ERR_SIGNAL_INVALID_ADDRESS);
        assert_eq!(handle, 0, "a failed creation must not write a handle");
    }

    let alice = new_device("alice", 1);
    for remote_device_id in [0u32, 128u32] {
        let mut out = vec![0xAAu8; 64];
        let mut out_len = 0usize;
        let mut kind = 0xAAu8;
        // SAFETY: every pointer is valid for its stated length.
        let status = unsafe {
            e2ee_core_signal_seal(
                alice,
                b"bob".as_ptr(),
                3,
                remote_device_id,
                b"x".as_ptr(),
                1,
                NOW_MS,
                out.as_mut_ptr(),
                out.len(),
                &mut out_len,
                &mut kind,
            )
        };
        assert_eq!(status, E2EE_ERR_SIGNAL_INVALID_ADDRESS);
        assert_eq!(out_len, 0);
        assert_eq!(kind, 0);
    }
    assert_eq!(release(alice), E2EE_ERR_OK);
}

#[test]
fn malformed_bundles_are_rejected() {
    let alice = new_device("alice", 1);
    let bob = new_device("bob", 1);
    let bundle = generate_bundle(alice);

    let truncated = bundle[..bundle.len() - 1].to_vec();
    assert_eq!(
        initiate(bob, "alice", 1, &truncated, NOW_MS),
        E2EE_ERR_SIGNAL_INVALID_BUNDLE
    );

    let mut trailing = bundle.clone();
    trailing.push(0);
    assert_eq!(
        initiate(bob, "alice", 1, &trailing, NOW_MS),
        E2EE_ERR_SIGNAL_INVALID_BUNDLE
    );

    let mut wrong_version = bundle.clone();
    wrong_version[0] = 2;
    assert_eq!(
        initiate(bob, "alice", 1, &wrong_version, NOW_MS),
        E2EE_ERR_SIGNAL_INVALID_BUNDLE
    );

    assert_eq!(
        initiate(bob, "alice", 1, &[], NOW_MS),
        E2EE_ERR_SIGNAL_INVALID_BUNDLE
    );

    let too_long = vec![1u8; BUNDLE_MAX_LEN + 1];
    assert_eq!(
        initiate(bob, "alice", 1, &too_long, NOW_MS),
        E2EE_ERR_SIGNAL_INVALID_BUNDLE
    );

    assert_eq!(release(alice), E2EE_ERR_OK);
    assert_eq!(release(bob), E2EE_ERR_OK);
}

#[test]
fn small_buffers_report_the_required_length() {
    let alice = new_device("alice", 1);
    let mut tiny = [0xAAu8; 1];
    let mut required = 0usize;
    // SAFETY: every pointer is valid for its stated length.
    let status = unsafe {
        e2ee_core_signal_pre_key_bundle_generate(
            alice,
            NOW_MS,
            1,
            2,
            3,
            tiny.as_mut_ptr(),
            tiny.len(),
            &mut required,
        )
    };
    assert_eq!(status, E2EE_ERR_BUFFER_TOO_SMALL);
    assert!(
        required > tiny.len(),
        "the required length must be reported"
    );
    assert_eq!(tiny, [0xAAu8; 1], "a sizing call writes no bytes");

    let mut bundle = vec![0u8; required];
    let mut written = 0usize;
    // SAFETY: bundle is valid for required writable bytes.
    let status = unsafe {
        e2ee_core_signal_pre_key_bundle_generate(
            alice,
            NOW_MS,
            1,
            2,
            3,
            bundle.as_mut_ptr(),
            bundle.len(),
            &mut written,
        )
    };
    assert_eq!(status, E2EE_ERR_OK);
    assert_eq!(written, required);
    bundle.truncate(written);

    // The bundle produced by the retry must be usable by a peer.
    let bob = new_device("bob", 1);
    assert_eq!(initiate(bob, "alice", 1, &bundle, NOW_MS), E2EE_ERR_OK);

    // seal reports the required length for a too-small buffer and keeps the
    // kind unset on failure.
    let mut tiny = [0xBBu8; 1];
    let mut required = 0usize;
    let mut kind = 0xCCu8;
    // SAFETY: every pointer is valid for its stated length.
    let status = unsafe {
        e2ee_core_signal_seal(
            bob,
            b"alice".as_ptr(),
            5,
            1,
            b"hello".as_ptr(),
            5,
            NOW_MS,
            tiny.as_mut_ptr(),
            tiny.len(),
            &mut required,
            &mut kind,
        )
    };
    assert_eq!(status, E2EE_ERR_BUFFER_TOO_SMALL);
    assert!(required > tiny.len());
    assert_eq!(kind, 0, "out_kind is cleared on failure");

    let mut ciphertext = vec![0u8; required];
    let mut written = 0usize;
    let mut kind = 0u8;
    // SAFETY: every pointer is valid for its stated length.
    let status = unsafe {
        e2ee_core_signal_seal(
            bob,
            b"alice".as_ptr(),
            5,
            1,
            b"hello".as_ptr(),
            5,
            NOW_MS,
            ciphertext.as_mut_ptr(),
            ciphertext.len(),
            &mut written,
            &mut kind,
        )
    };
    assert_eq!(status, E2EE_ERR_OK);
    assert_eq!(written, required);
    ciphertext.truncate(written);
    assert_eq!(kind, 1);
    let opened = open(alice, "bob", 1, kind, &ciphertext).expect("retry ciphertext opens");
    assert_eq!(opened, b"hello");

    assert_eq!(release(alice), E2EE_ERR_OK);
    assert_eq!(release(bob), E2EE_ERR_OK);
}

#[test]
fn negative_and_out_of_range_timestamps_are_rejected() {
    let alice = new_device("alice", 1);

    let mut out = vec![0u8; 8 * 1024];
    let mut out_len = 555usize;
    // SAFETY: every pointer is valid for its stated length.
    let status = unsafe {
        e2ee_core_signal_pre_key_bundle_generate(
            alice,
            -1,
            1,
            2,
            3,
            out.as_mut_ptr(),
            out.len(),
            &mut out_len,
        )
    };
    assert_eq!(status, E2EE_ERR_SIGNAL_INVALID_TIMESTAMP);
    assert_eq!(out_len, 0);

    assert_eq!(
        initiate(alice, "bob", 1, &[], -1),
        E2EE_ERR_SIGNAL_INVALID_TIMESTAMP
    );

    let mut out_len = 555usize;
    let mut kind = 0xFFu8;
    // SAFETY: every pointer is valid for its stated length.
    let status = unsafe {
        e2ee_core_signal_seal(
            alice,
            b"bob".as_ptr(),
            3,
            1,
            b"x".as_ptr(),
            1,
            -1,
            out.as_mut_ptr(),
            out.len(),
            &mut out_len,
            &mut kind,
        )
    };
    assert_eq!(status, E2EE_ERR_SIGNAL_INVALID_TIMESTAMP);
    assert_eq!(out_len, 0);
    assert_eq!(kind, 0);

    assert_eq!(release(alice), E2EE_ERR_OK);
}

#[test]
fn seal_without_a_session_reports_session_not_found() {
    let alice = new_device("alice", 1);
    let status = seal(alice, "bob", 1, b"x", NOW_MS).expect_err("no session exists yet");
    assert_eq!(status, E2EE_ERR_SIGNAL_SESSION_NOT_FOUND);
    assert_eq!(release(alice), E2EE_ERR_OK);
}

fn open_with_capacity(
    handle: u64,
    remote_account: &str,
    remote_device_id: u32,
    kind: u8,
    ciphertext: &[u8],
    out_cap: usize,
    guard: usize,
) -> (i32, usize, Vec<u8>) {
    let mut out = vec![0xAAu8; out_cap + guard];
    let mut out_len = 999usize;
    // SAFETY: out is valid for out_cap + guard writable bytes, the function is
    // told only out_cap, and out_len is writable.
    let status = unsafe {
        e2ee_core_signal_open(
            handle,
            remote_account.as_ptr(),
            remote_account.len(),
            remote_device_id,
            kind,
            ciphertext.as_ptr(),
            ciphertext.len(),
            out.as_mut_ptr(),
            out_cap,
            &mut out_len,
        )
    };
    (status, out_len, out)
}

#[test]
fn undersized_open_buffer_reports_too_small_without_consuming_state() {
    let alice = new_device("alice", 1);
    let bob = new_device("bob", 1);
    let bundle = generate_bundle(alice);
    assert_eq!(initiate(bob, "alice", 1, &bundle, NOW_MS), E2EE_ERR_OK);

    let plaintext = b"do not lose this plaintext";
    let (kind, ciphertext) = seal(bob, "alice", 1, plaintext, NOW_MS).expect("bob seal");
    let guard = 16usize;

    // Zero capacity must fail without writing a single byte. With
    // out_cap == 0 the guard bytes start at index 0, so the whole allocation
    // must still hold the sentinel; out[guard..] would be an empty slice and
    // would prove nothing.
    let (status, out_len, out) = open_with_capacity(alice, "bob", 1, kind, &ciphertext, 0, guard);
    assert_eq!(status, E2EE_ERR_BUFFER_TOO_SMALL);
    assert_eq!(out_len, 0);
    assert_eq!(out.len(), guard);
    assert!(
        out.iter().all(|byte| *byte == 0xAA),
        "a zero-capacity open must not write a single byte"
    );

    // One byte short of ciphertext_len: the whole buffer is zeroed, nothing
    // past out_cap is written, and *out_len is 0.
    let out_cap = ciphertext.len() - 1;
    let (status, out_len, out) =
        open_with_capacity(alice, "bob", 1, kind, &ciphertext, out_cap, guard);
    assert_eq!(status, E2EE_ERR_BUFFER_TOO_SMALL);
    assert_eq!(out_len, 0);
    assert!(
        out[..out_cap].iter().all(|byte| *byte == 0),
        "an undersized open must leave the output buffer zeroed"
    );
    assert!(
        out[out_cap..].iter().all(|byte| *byte == 0xAA),
        "nothing may be written past out_cap"
    );

    // No protocol state was consumed: the same ciphertext still opens.
    let opened = open(alice, "bob", 1, kind, &ciphertext).expect("reopen after too-small buffer");
    assert_eq!(opened, plaintext);

    assert_eq!(release(alice), E2EE_ERR_OK);
    assert_eq!(release(bob), E2EE_ERR_OK);
}

#[test]
fn open_accepts_out_cap_equal_to_ciphertext_len_for_every_size() {
    let sizes = [0usize, 1, 15, 16, 100, 1024, 4096];
    for size in sizes {
        let alice = new_device("alice", 1);
        let bob = new_device("bob", 1);
        let bundle = generate_bundle(alice);
        assert_eq!(initiate(bob, "alice", 1, &bundle, NOW_MS), E2EE_ERR_OK);

        let plaintext: Vec<u8> = (0..size).map(|index| (index % 251) as u8).collect();
        let (kind, ciphertext) = seal(bob, "alice", 1, &plaintext, NOW_MS).expect("bob seal");
        assert!(
            plaintext.len() <= ciphertext.len(),
            "plaintext is never longer than its ciphertext"
        );

        let guard = 8usize;
        let (status, out_len, out) =
            open_with_capacity(alice, "bob", 1, kind, &ciphertext, ciphertext.len(), guard);
        assert_eq!(
            status, E2EE_ERR_OK,
            "size {size} must open at out_cap == ciphertext_len"
        );
        assert_eq!(out_len, plaintext.len());
        assert_eq!(&out[..out_len], plaintext.as_slice());
        assert!(
            out[out_len..ciphertext.len()].iter().all(|byte| *byte == 0),
            "unused output bytes must stay zeroed"
        );
        assert!(
            out[ciphertext.len()..].iter().all(|byte| *byte == 0xAA),
            "nothing may be written past out_cap"
        );

        assert_eq!(release(alice), E2EE_ERR_OK);
        assert_eq!(release(bob), E2EE_ERR_OK);
    }
}

#[test]
fn bundle_device_id_must_match_the_requested_remote_device() {
    let alice_device1 = new_device("alice", 1);
    let alice_device2 = new_device("alice", 2);
    let bob = new_device("bob", 1);

    let bundle_for_device2 = generate_bundle(alice_device2);
    assert_eq!(bundle_for_device2[5], 2, "bundle blob carries device_id 2");
    let bundle_for_device1 = generate_bundle(alice_device1);
    assert_eq!(bundle_for_device1[5], 1, "bundle blob carries device_id 1");

    // A bundle for device 2 must not be accepted when initiating device 1.
    assert_eq!(
        initiate(bob, "alice", 1, &bundle_for_device2, NOW_MS),
        E2EE_ERR_SIGNAL_INVALID_BUNDLE
    );
    assert_eq!(
        initiate(bob, "alice", 2, &bundle_for_device1, NOW_MS),
        E2EE_ERR_SIGNAL_INVALID_BUNDLE
    );

    // A matching bundle still works end to end.
    assert_eq!(
        initiate(bob, "alice", 1, &bundle_for_device1, NOW_MS),
        E2EE_ERR_OK
    );
    let plaintext = b"matching device id";
    let (kind, ciphertext) = seal(bob, "alice", 1, plaintext, NOW_MS).expect("bob seal");
    let opened = open(alice_device1, "bob", 1, kind, &ciphertext).expect("alice open");
    assert_eq!(opened, plaintext);

    assert_eq!(release(alice_device1), E2EE_ERR_OK);
    assert_eq!(release(alice_device2), E2EE_ERR_OK);
    assert_eq!(release(bob), E2EE_ERR_OK);
}

#[test]
fn prekey_outer_version_byte_low_nibble_is_not_authenticated() {
    let plaintext = b"version byte pinning";

    // Flipping any bit of the low nibble is accepted by the pinned libsignal
    // and yields exactly the original plaintext.
    for bit in [0x01u8, 0x02, 0x04, 0x08] {
        let alice = new_device("alice", 1);
        let bob = new_device("bob", 1);
        let bundle = generate_bundle(alice);
        assert_eq!(initiate(bob, "alice", 1, &bundle, NOW_MS), E2EE_ERR_OK);
        let (kind, ciphertext) = seal(bob, "alice", 1, plaintext, NOW_MS).expect("bob seal");
        assert_eq!(kind, 1, "prekey kind");
        assert_eq!(ciphertext[0], 0x44, "pinned PreKey version byte");
        let mut mutated = ciphertext.clone();
        mutated[0] ^= bit;
        let opened = open(alice, "bob", 1, kind, &mutated)
            .expect("low nibble mutation is accepted by the pinned libsignal");
        assert_eq!(opened, plaintext);
        assert_eq!(release(alice), E2EE_ERR_OK);
        assert_eq!(release(bob), E2EE_ERR_OK);
    }

    // Flipping any bit of the high nibble is rejected and zeroes the buffer.
    for bit in [0x10u8, 0x20, 0x40, 0x80] {
        let alice = new_device("alice", 1);
        let bob = new_device("bob", 1);
        let bundle = generate_bundle(alice);
        assert_eq!(initiate(bob, "alice", 1, &bundle, NOW_MS), E2EE_ERR_OK);
        let (kind, ciphertext) = seal(bob, "alice", 1, plaintext, NOW_MS).expect("bob seal");
        assert_eq!(kind, 1, "prekey kind");
        let mut mutated = ciphertext.clone();
        mutated[0] ^= bit;

        let out_cap = ciphertext.len();
        let (status, out_len, out) =
            open_with_capacity(alice, "bob", 1, kind, &mutated, out_cap, 8);
        assert_ne!(status, E2EE_ERR_OK, "high nibble mutation must be rejected");
        assert_eq!(out_len, 0);
        assert!(
            out[..out_cap].iter().all(|byte| *byte == 0),
            "a rejected open must leave the output buffer zeroed"
        );
        assert_eq!(release(alice), E2EE_ERR_OK);
        assert_eq!(release(bob), E2EE_ERR_OK);
    }
}

#[test]
fn session_exists_reports_state_without_consuming_it() {
    let alice = new_device("alice", 1);
    let bob = new_device("bob", 1);
    let bundle = generate_bundle(bob);

    let mut exists = 9u8;
    // SAFETY: every pointer is valid for its stated length.
    let status = unsafe {
        e2ee_core_signal_session_exists(alice, b"bob".as_ptr(), 3, 1, &mut exists)
    };
    assert_eq!(status, E2EE_ERR_OK);
    assert_eq!(exists, 0, "no session exists before an initiation");

    assert_eq!(initiate(alice, "bob", 1, &bundle, NOW_MS), E2EE_ERR_OK);

    let mut exists = 9u8;
    // SAFETY: every pointer is valid for its stated length.
    let status = unsafe {
        e2ee_core_signal_session_exists(alice, b"bob".as_ptr(), 3, 1, &mut exists)
    };
    assert_eq!(status, E2EE_ERR_OK);
    assert_eq!(exists, 1, "the initiator holds a session after initiation");

    // The responder still holds none until it decrypts a message.
    let mut exists = 9u8;
    // SAFETY: every pointer is valid for its stated length.
    let status = unsafe {
        e2ee_core_signal_session_exists(bob, b"alice".as_ptr(), 5, 1, &mut exists)
    };
    assert_eq!(status, E2EE_ERR_OK);
    assert_eq!(exists, 0);

    // The query consumes nothing: a message sealed after it still opens.
    let (kind, ciphertext) = seal(alice, "bob", 1, b"after query", NOW_MS).expect("seal");
    assert_eq!(open(bob, "alice", 1, kind, &ciphertext).expect("open"), b"after query");

    // A null output pointer is refused before anything else happens.
    // SAFETY: the null pointer is the point of the test.
    let status = unsafe {
        e2ee_core_signal_session_exists(alice, b"bob".as_ptr(), 3, 1, std::ptr::null_mut())
    };
    assert_eq!(status, E2EE_ERR_NULL_POINTER);

    // An unknown handle is refused and leaves the output untouched.
    let mut exists = 7u8;
    // SAFETY: every pointer is valid for its stated length.
    let status = unsafe {
        e2ee_core_signal_session_exists(1u64 << 40, b"bob".as_ptr(), 3, 1, &mut exists)
    };
    assert_eq!(status, E2EE_ERR_INVALID_HANDLE);
    assert_eq!(exists, 0, "a refused call must not report a session");

    assert_eq!(release(alice), E2EE_ERR_OK);
    assert_eq!(release(bob), E2EE_ERR_OK);
}

#[test]
fn bundle_identity_reports_the_bundled_identity_key_and_device_id() {
    let bob = new_device("bob", 1);
    let bundle = generate_bundle(bob);
    let bob_identity = identity_public_key(bob).expect("bob identity key");

    let mut out = vec![0u8; 256];
    let mut out_len = 0usize;
    let mut device_id = 0u8;
    // SAFETY: every pointer is valid for its stated length.
    let status = unsafe {
        e2ee_core_signal_bundle_identity(
            bundle.as_ptr(),
            bundle.len(),
            out.as_mut_ptr(),
            out.len(),
            &mut out_len,
            &mut device_id,
        )
    };
    assert_eq!(status, E2EE_ERR_OK);
    out.truncate(out_len);
    assert_eq!(out, bob_identity, "the bundle must carry the device identity key");
    assert_eq!(device_id, 1);

    // A buffer that cannot hold the key is refused, and nothing is written.
    let mut small = [0u8; 1];
    let mut small_len = 0usize;
    let mut small_device = 9u8;
    // SAFETY: every pointer is valid for its stated length.
    let status = unsafe {
        e2ee_core_signal_bundle_identity(
            bundle.as_ptr(),
            bundle.len(),
            small.as_mut_ptr(),
            small.len(),
            &mut small_len,
            &mut small_device,
        )
    };
    assert_eq!(status, E2EE_ERR_BUFFER_TOO_SMALL);
    assert_eq!(small_len, 0);

    // A malformed blob is refused as an invalid bundle.
    let mut out = vec![0u8; 256];
    let mut out_len = 0usize;
    let mut device_id = 0u8;
    let malformed = b"not a bundle";
    // SAFETY: every pointer is valid for its stated length.
    let status = unsafe {
        e2ee_core_signal_bundle_identity(
            malformed.as_ptr(),
            malformed.len(),
            out.as_mut_ptr(),
            out.len(),
            &mut out_len,
            &mut device_id,
        )
    };
    assert_eq!(status, E2EE_ERR_SIGNAL_INVALID_BUNDLE);
    assert_eq!(out_len, 0);

    // A null output pointer is refused before anything else happens.
    // SAFETY: the null pointer is the point of the test.
    let status = unsafe {
        e2ee_core_signal_bundle_identity(
            bundle.as_ptr(),
            bundle.len(),
            std::ptr::null_mut(),
            0,
            &mut out_len,
            &mut device_id,
        )
    };
    assert_eq!(status, E2EE_ERR_NULL_POINTER);

    assert_eq!(release(bob), E2EE_ERR_OK);
}
