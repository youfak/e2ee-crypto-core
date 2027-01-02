//! C ABI tests for exporting and restoring the Signal 1:1 protocol state
//! (KI-194), native only.
//!
//! Every operation here goes through `e2ee_core_signal_*` exactly the way a Go
//! cgo host would call it. No test bypasses the boundary.

#![cfg(not(target_arch = "wasm32"))]

use e2ee_crypto_core::error::{
    E2EE_ERR_BUFFER_TOO_SMALL, E2EE_ERR_NULL_POINTER, E2EE_ERR_OK, E2EE_ERR_SIGNAL_INVALID_STATE,
};
use e2ee_crypto_core::ffi::{
    e2ee_core_signal_device_create_from_state, e2ee_core_signal_device_new,
    e2ee_core_signal_device_release, e2ee_core_signal_identity_public_key, e2ee_core_signal_open,
    e2ee_core_signal_pre_key_bundle_generate, e2ee_core_signal_seal,
    e2ee_core_signal_session_initiate, e2ee_core_signal_state_export,
};

const NOW_MS: i64 = 1_790_000_000_000;

fn new_device(account: &str, device_id: u32) -> u64 {
    let mut handle = 0u64;
    let account = account.as_bytes();
    // SAFETY: the account slice is valid for its length and handle is writable.
    let status = unsafe {
        e2ee_core_signal_device_new(account.as_ptr(), account.len(), device_id, &mut handle)
    };
    assert_eq!(status, E2EE_ERR_OK, "device_new must succeed");
    handle
}

fn release(handle: u64) {
    // SAFETY: handle is an integer; no pointer is dereferenced.
    assert_eq!(unsafe { e2ee_core_signal_device_release(handle) }, E2EE_ERR_OK);
}

fn identity_public_key(handle: u64) -> Vec<u8> {
    let mut out = vec![0u8; 64];
    let mut out_len = 0usize;
    // SAFETY: out is valid for out.len() writable bytes and out_len is writable.
    let status = unsafe {
        e2ee_core_signal_identity_public_key(handle, out.as_mut_ptr(), out.len(), &mut out_len)
    };
    assert_eq!(status, E2EE_ERR_OK);
    out.truncate(out_len);
    out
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
    assert_eq!(status, E2EE_ERR_OK);
    out.truncate(out_len);
    out
}

fn initiate(handle: u64, remote_account: &str, bundle: &[u8]) {
    let account = remote_account.as_bytes();
    // SAFETY: both slices are valid for their lengths.
    let status = unsafe {
        e2ee_core_signal_session_initiate(
            handle,
            account.as_ptr(),
            account.len(),
            1,
            bundle.as_ptr(),
            bundle.len(),
            NOW_MS,
        )
    };
    assert_eq!(status, E2EE_ERR_OK, "initiate must succeed");
}

fn seal(handle: u64, remote_account: &str, plaintext: &[u8]) -> (Vec<u8>, u8) {
    let account = remote_account.as_bytes();
    let mut out = vec![0u8; plaintext.len() + 64 * 1024];
    let mut out_len = 0usize;
    let mut out_kind = 0u8;
    // SAFETY: every pointer is valid for the stated number of bytes.
    let status = unsafe {
        e2ee_core_signal_seal(
            handle,
            account.as_ptr(),
            account.len(),
            1,
            plaintext.as_ptr(),
            plaintext.len(),
            NOW_MS,
            out.as_mut_ptr(),
            out.len(),
            &mut out_len,
            &mut out_kind,
        )
    };
    assert_eq!(status, E2EE_ERR_OK, "seal must succeed");
    out.truncate(out_len);
    (out, out_kind)
}

fn open(handle: u64, remote_account: &str, kind: u8, ciphertext: &[u8]) -> Vec<u8> {
    let account = remote_account.as_bytes();
    let mut out = vec![0u8; ciphertext.len()];
    let mut out_len = 0usize;
    // SAFETY: every pointer is valid for the stated number of bytes.
    let status = unsafe {
        e2ee_core_signal_open(
            handle,
            account.as_ptr(),
            account.len(),
            1,
            kind,
            ciphertext.as_ptr(),
            ciphertext.len(),
            out.as_mut_ptr(),
            out.len(),
            &mut out_len,
        )
    };
    assert_eq!(status, E2EE_ERR_OK, "open must succeed");
    out.truncate(out_len);
    out
}

fn export_state(handle: u64) -> Vec<u8> {
    let mut out = vec![0u8; 4 * 1024 * 1024];
    let mut out_len = 0usize;
    // SAFETY: out is valid for out.len() writable bytes and out_len is writable.
    let status =
        unsafe { e2ee_core_signal_state_export(handle, out.as_mut_ptr(), out.len(), &mut out_len) };
    assert_eq!(status, E2EE_ERR_OK, "state export must succeed");
    out.truncate(out_len);
    out
}

fn create_from_state(account: &str, device_id: u32, state: &[u8]) -> Result<u64, i32> {
    let account_bytes = account.as_bytes();
    let mut handle = 0u64;
    // SAFETY: every pointer is valid for the stated number of bytes.
    let status = unsafe {
        e2ee_core_signal_device_create_from_state(
            account_bytes.as_ptr(),
            account_bytes.len(),
            device_id,
            state.as_ptr(),
            state.len(),
            &mut handle,
        )
    };
    if status != E2EE_ERR_OK {
        return Err(status);
    }
    Ok(handle)
}

#[test]
fn a_device_restored_through_the_c_abi_continues_its_conversation() {
    let alice = new_device("alice", 1);
    let bob = new_device("bob", 1);

    let bundle = generate_bundle(bob);
    initiate(alice, "bob", &bundle);

    let (first, first_kind) = seal(alice, "bob", b"one");
    assert_eq!(first_kind, 1, "the first message is a PreKey message");
    assert_eq!(open(bob, "alice", first_kind, &first), b"one");

    let (reply, reply_kind) = seal(bob, "alice", b"two");
    assert_eq!(reply_kind, 2, "the reply is a Whisper message");
    assert_eq!(open(alice, "bob", reply_kind, &reply), b"two");

    let alice_identity = identity_public_key(alice);
    let alice_state = export_state(alice);
    let bob_state = export_state(bob);

    // The application restarts: both handles are gone.
    release(alice);
    release(bob);

    let alice = create_from_state("alice", 1, &alice_state).expect("alice restore");
    let bob = create_from_state("bob", 1, &bob_state).expect("bob restore");

    assert_eq!(
        identity_public_key(alice),
        alice_identity,
        "the published identity must not change across a restart"
    );

    let (third, third_kind) = seal(alice, "bob", b"three");
    assert_eq!(
        third_kind, 2,
        "the restored session is still acknowledged, so this is a Whisper message"
    );
    assert_eq!(open(bob, "alice", third_kind, &third), b"three");

    let (fourth, fourth_kind) = seal(bob, "alice", b"four");
    assert_eq!(open(alice, "bob", fourth_kind, &fourth), b"four");

    release(alice);
    release(bob);
}

#[test]
fn a_foreign_or_malformed_state_is_refused_through_the_c_abi() {
    let bob = new_device("bob", 1);
    let state = export_state(bob);
    release(bob);

    assert_eq!(
        create_from_state("carol", 1, &state),
        Err(E2EE_ERR_SIGNAL_INVALID_STATE)
    );
    assert_eq!(
        create_from_state("bob", 2, &state),
        Err(E2EE_ERR_SIGNAL_INVALID_STATE)
    );
    assert_eq!(create_from_state("bob", 1, &[]), Err(E2EE_ERR_SIGNAL_INVALID_STATE));

    let mut trailing = state.clone();
    trailing.push(0);
    assert_eq!(
        create_from_state("bob", 1, &trailing),
        Err(E2EE_ERR_SIGNAL_INVALID_STATE)
    );

    let mut wrong_version = state.clone();
    wrong_version[0] ^= 0xFF;
    assert_eq!(
        create_from_state("bob", 1, &wrong_version),
        Err(E2EE_ERR_SIGNAL_INVALID_STATE)
    );

    assert_eq!(
        create_from_state("bob", 1, &state[..state.len() / 2]),
        Err(E2EE_ERR_SIGNAL_INVALID_STATE)
    );
}

#[test]
fn a_null_handle_pointer_is_refused_before_anything_is_loaded() {
    let bob = new_device("bob", 1);
    let state = export_state(bob);
    release(bob);

    let account = b"bob";
    // SAFETY: every pointer is valid for the stated number of bytes; the
    // handle pointer is deliberately null.
    let status = unsafe {
        e2ee_core_signal_device_create_from_state(
            account.as_ptr(),
            account.len(),
            1,
            state.as_ptr(),
            state.len(),
            core::ptr::null_mut(),
        )
    };
    assert_eq!(status, E2EE_ERR_NULL_POINTER);
}

#[test]
fn exporting_into_a_too_small_buffer_reports_the_required_length_and_can_be_retried() {
    let bob = new_device("bob", 1);
    let expected = export_state(bob);

    let mut small = vec![0u8; 1];
    let mut out_len = 0usize;
    // SAFETY: small is valid for one writable byte and out_len is writable.
    let status = unsafe {
        e2ee_core_signal_state_export(bob, small.as_mut_ptr(), small.len(), &mut out_len)
    };
    assert_eq!(status, E2EE_ERR_BUFFER_TOO_SMALL);
    assert_eq!(
        out_len,
        expected.len(),
        "the required length must be reported so the caller can size the buffer"
    );

    // Exporting is a pure read, so a retry produces the same bytes.
    assert_eq!(export_state(bob), expected);
    release(bob);
}
