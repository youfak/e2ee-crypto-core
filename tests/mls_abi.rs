//! MLS (RFC 9420) C ABI: native-only behavioural and boundary tests.
//!
//! Every test drives the exported `extern "C"` entry points exactly as a host
//! would, against the real pinned openmls crate. Nothing is ignored or skipped.

#![cfg(not(target_arch = "wasm32"))]

use e2ee_crypto_core::error::{
    E2EE_ERR_BUFFER_TOO_SMALL, E2EE_ERR_INVALID_HANDLE, E2EE_ERR_MLS_GROUP_NOT_FOUND,
    E2EE_ERR_MLS_INVALID_IDENTITY, E2EE_ERR_MLS_INVALID_MESSAGE, E2EE_ERR_MLS_LIMIT_EXCEEDED,
    E2EE_ERR_MLS_MESSAGE_REJECTED, E2EE_ERR_OK,
};

const GROUP_ID: &[u8] = b"group-1";
const PLAINTEXT: &[u8] = b"hello over the abi";

extern "C" {
    fn e2ee_core_mls_limits(
        out_max_plaintext: *mut usize,
        out_max_control: *mut usize,
        out_max_group_id: *mut usize,
        out_max_identity: *mut usize,
    ) -> i32;
    fn e2ee_core_mls_device_new(
        identity: *const u8,
        identity_len: usize,
        out_handle: *mut u64,
    ) -> i32;
    fn e2ee_core_mls_device_create_from_state(
        state: *const u8,
        state_len: usize,
        out_handle: *mut u64,
    ) -> i32;
    fn e2ee_core_mls_device_release(handle: u64) -> i32;
    fn e2ee_core_mls_state_export(
        handle: u64,
        out: *mut u8,
        out_cap: usize,
        out_len: *mut usize,
    ) -> i32;
    fn e2ee_core_mls_signature_public_key(
        handle: u64,
        out: *mut u8,
        out_cap: usize,
        out_len: *mut usize,
    ) -> i32;
    fn e2ee_core_mls_key_package_generate(
        handle: u64,
        out: *mut u8,
        out_cap: usize,
        out_len: *mut usize,
    ) -> i32;
    fn e2ee_core_mls_key_package_identity(
        key_package: *const u8,
        key_package_len: usize,
        out_identity: *mut u8,
        out_identity_cap: usize,
        out_identity_len: *mut usize,
        out_signature_key: *mut u8,
        out_signature_key_cap: usize,
        out_signature_key_len: *mut usize,
    ) -> i32;
    fn e2ee_core_mls_group_create(handle: u64, group_id: *const u8, group_id_len: usize) -> i32;
    fn e2ee_core_mls_group_join(
        handle: u64,
        welcome: *const u8,
        welcome_len: usize,
        out: *mut u8,
        out_cap: usize,
        out_len: *mut usize,
    ) -> i32;
    fn e2ee_core_mls_add_member(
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
    ) -> i32;
    fn e2ee_core_mls_remove_member(
        handle: u64,
        group_id: *const u8,
        group_id_len: usize,
        identity: *const u8,
        identity_len: usize,
        out_commit: *mut u8,
        out_commit_cap: usize,
        out_commit_len: *mut usize,
    ) -> i32;
    fn e2ee_core_mls_seal(
        handle: u64,
        group_id: *const u8,
        group_id_len: usize,
        plaintext: *const u8,
        plaintext_len: usize,
        out: *mut u8,
        out_cap: usize,
        out_len: *mut usize,
    ) -> i32;
    fn e2ee_core_mls_receive(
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
    ) -> i32;
    fn e2ee_core_mls_epoch(
        handle: u64,
        group_id: *const u8,
        group_id_len: usize,
        out_epoch: *mut u64,
    ) -> i32;
    fn e2ee_core_mls_member_count(
        handle: u64,
        group_id: *const u8,
        group_id_len: usize,
        out_count: *mut usize,
    ) -> i32;
    fn e2ee_core_mls_member_identities(
        handle: u64,
        group_id: *const u8,
        group_id_len: usize,
        out: *mut u8,
        out_cap: usize,
        out_len: *mut usize,
    ) -> i32;
}

struct Limits {
    plaintext: usize,
    control: usize,
    group_id: usize,
    identity: usize,
}

fn limits() -> Limits {
    let (mut plaintext, mut control, mut group_id, mut identity) = (0usize, 0usize, 0usize, 0usize);
    let rc =
        unsafe { e2ee_core_mls_limits(&mut plaintext, &mut control, &mut group_id, &mut identity) };
    assert_eq!(rc, E2EE_ERR_OK, "limits");
    Limits {
        plaintext,
        control,
        group_id,
        identity,
    }
}

fn new_device(identity: &[u8]) -> u64 {
    let mut handle = 0u64;
    let rc = unsafe { e2ee_core_mls_device_new(identity.as_ptr(), identity.len(), &mut handle) };
    assert_eq!(rc, E2EE_ERR_OK, "device new");
    assert_ne!(handle, 0, "a live handle is never zero");
    handle
}

fn key_package(handle: u64) -> Vec<u8> {
    let mut buf = vec![0u8; limits().control];
    let mut len = 0usize;
    let rc = unsafe {
        e2ee_core_mls_key_package_generate(handle, buf.as_mut_ptr(), buf.len(), &mut len)
    };
    assert_eq!(rc, E2EE_ERR_OK, "key package generate");
    buf.truncate(len);
    buf
}

fn create_group(handle: u64) {
    let rc = unsafe { e2ee_core_mls_group_create(handle, GROUP_ID.as_ptr(), GROUP_ID.len()) };
    assert_eq!(rc, E2EE_ERR_OK, "group create");
}

fn epoch_of(handle: u64) -> u64 {
    let mut epoch = 0u64;
    let rc = unsafe { e2ee_core_mls_epoch(handle, GROUP_ID.as_ptr(), GROUP_ID.len(), &mut epoch) };
    assert_eq!(rc, E2EE_ERR_OK, "epoch");
    epoch
}

fn member_count_of(handle: u64) -> usize {
    let mut count = 0usize;
    let rc = unsafe {
        e2ee_core_mls_member_count(handle, GROUP_ID.as_ptr(), GROUP_ID.len(), &mut count)
    };
    assert_eq!(rc, E2EE_ERR_OK, "member count");
    count
}

fn add_member(handle: u64, key_package: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let cap = limits().control;
    let mut commit = vec![0u8; cap];
    let mut welcome = vec![0u8; cap];
    let (mut commit_len, mut welcome_len) = (0usize, 0usize);
    let rc = unsafe {
        e2ee_core_mls_add_member(
            handle,
            GROUP_ID.as_ptr(),
            GROUP_ID.len(),
            key_package.as_ptr(),
            key_package.len(),
            commit.as_mut_ptr(),
            commit.len(),
            &mut commit_len,
            welcome.as_mut_ptr(),
            welcome.len(),
            &mut welcome_len,
        )
    };
    assert_eq!(rc, E2EE_ERR_OK, "add member");
    commit.truncate(commit_len);
    welcome.truncate(welcome_len);
    (commit, welcome)
}

fn join_group(handle: u64, welcome: &[u8]) -> Vec<u8> {
    let mut group_id = vec![0u8; limits().group_id];
    let mut len = 0usize;
    let rc = unsafe {
        e2ee_core_mls_group_join(
            handle,
            welcome.as_ptr(),
            welcome.len(),
            group_id.as_mut_ptr(),
            group_id.len(),
            &mut len,
        )
    };
    assert_eq!(rc, E2EE_ERR_OK, "group join");
    group_id.truncate(len);
    group_id
}

fn seal(handle: u64, plaintext: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; limits().control];
    let mut len = 0usize;
    let rc = unsafe {
        e2ee_core_mls_seal(
            handle,
            GROUP_ID.as_ptr(),
            GROUP_ID.len(),
            plaintext.as_ptr(),
            plaintext.len(),
            out.as_mut_ptr(),
            out.len(),
            &mut len,
        )
    };
    assert_eq!(rc, E2EE_ERR_OK, "seal");
    out.truncate(len);
    out
}

fn receive(handle: u64, message: &[u8]) -> (u8, u64, Vec<u8>) {
    let mut out = vec![0u8; limits().plaintext];
    let (mut kind, mut epoch, mut len) = (0u8, 0u64, 0usize);
    let rc = unsafe {
        e2ee_core_mls_receive(
            handle,
            GROUP_ID.as_ptr(),
            GROUP_ID.len(),
            message.as_ptr(),
            message.len(),
            &mut kind,
            &mut epoch,
            out.as_mut_ptr(),
            out.len(),
            &mut len,
        )
    };
    assert_eq!(rc, E2EE_ERR_OK, "receive");
    out.truncate(len);
    (kind, epoch, out)
}

/// Alice creates `group-1`, adds Bob, and Bob joins from the Welcome. Both end
/// at epoch 1.
struct Pair {
    alice: u64,
    bob: u64,
}

fn pair_at_epoch_one() -> Pair {
    let alice = new_device(b"alice");
    let bob = new_device(b"bob");
    let bob_key_package = key_package(bob);
    create_group(alice);
    let (_commit, welcome) = add_member(alice, &bob_key_package);
    let group_id = join_group(bob, &welcome);
    assert_eq!(group_id, GROUP_ID);
    Pair { alice, bob }
}

#[test]
fn limits_are_reported_and_non_zero() {
    let lim = limits();
    assert!(lim.plaintext > 0, "plaintext limit");
    assert!(lim.control >= lim.plaintext, "control limit");
    assert!(lim.group_id > 0, "group id limit");
    assert!(lim.identity > 0, "identity limit");
}

#[test]
fn device_new_rejects_an_empty_identity() {
    let mut handle = 0u64;
    let rc = unsafe { e2ee_core_mls_device_new(core::ptr::null(), 0, &mut handle) };
    assert_eq!(rc, E2EE_ERR_MLS_INVALID_IDENTITY);
    assert_eq!(handle, 0, "no handle is written on failure");
}

#[test]
fn unknown_and_released_handles_are_rejected() {
    let alice = new_device(b"alice");
    assert_eq!(unsafe { e2ee_core_mls_device_release(alice) }, E2EE_ERR_OK);
    assert_eq!(
        unsafe { e2ee_core_mls_device_release(alice) },
        E2EE_ERR_INVALID_HANDLE
    );

    let mut epoch = 0u64;
    let rc = unsafe { e2ee_core_mls_epoch(alice, GROUP_ID.as_ptr(), GROUP_ID.len(), &mut epoch) };
    assert_eq!(rc, E2EE_ERR_INVALID_HANDLE);

    let rc = unsafe { e2ee_core_mls_epoch(999_999, GROUP_ID.as_ptr(), GROUP_ID.len(), &mut epoch) };
    assert_eq!(rc, E2EE_ERR_INVALID_HANDLE);
}

#[test]
fn two_devices_complete_a_group_handshake_over_the_abi() {
    let pair = pair_at_epoch_one();
    assert_eq!(epoch_of(pair.alice), 1);
    assert_eq!(epoch_of(pair.bob), 1);
    assert_eq!(member_count_of(pair.alice), 2);
    assert_eq!(member_count_of(pair.bob), 2);

    let ciphertext = seal(pair.alice, PLAINTEXT);
    assert!(!ciphertext.is_empty());
    let (kind, _epoch, plaintext) = receive(pair.bob, &ciphertext);
    assert_eq!(kind, 1, "an application message is kind 1");
    assert_eq!(plaintext, PLAINTEXT);

    assert_eq!(
        unsafe { e2ee_core_mls_device_release(pair.alice) },
        E2EE_ERR_OK
    );
    assert_eq!(
        unsafe { e2ee_core_mls_device_release(pair.bob) },
        E2EE_ERR_OK
    );
}

#[test]
fn a_commit_is_reported_as_kind_two_with_the_new_epoch() {
    let pair = pair_at_epoch_one();
    let charlie = new_device(b"charlie");
    let charlie_key_package = key_package(charlie);
    let (commit, _welcome) = add_member(pair.alice, &charlie_key_package);

    let (kind, epoch, plaintext) = receive(pair.bob, &commit);
    assert_eq!(kind, 2, "a commit is kind 2");
    assert_eq!(epoch, 2);
    assert!(plaintext.is_empty(), "a commit carries no plaintext");
    assert_eq!(epoch_of(pair.bob), 2);

    assert_eq!(
        unsafe { e2ee_core_mls_device_release(charlie) },
        E2EE_ERR_OK
    );
}

#[test]
fn add_member_with_insufficient_capacity_does_not_consume_state() {
    let lim = limits();
    let alice = new_device(b"alice");
    let bob = new_device(b"bob");
    let bob_key_package = key_package(bob);
    create_group(alice);
    assert_eq!(epoch_of(alice), 0);
    assert_eq!(member_count_of(alice), 1);

    let mut small_commit = vec![0u8; 16];
    let mut small_welcome = vec![0u8; 16];
    let (mut commit_len, mut welcome_len) = (0usize, 0usize);
    let rc = unsafe {
        e2ee_core_mls_add_member(
            alice,
            GROUP_ID.as_ptr(),
            GROUP_ID.len(),
            bob_key_package.as_ptr(),
            bob_key_package.len(),
            small_commit.as_mut_ptr(),
            small_commit.len(),
            &mut commit_len,
            small_welcome.as_mut_ptr(),
            small_welcome.len(),
            &mut welcome_len,
        )
    };
    assert_eq!(rc, E2EE_ERR_BUFFER_TOO_SMALL);
    assert_eq!(commit_len, lim.control, "the required capacity is reported");
    assert_eq!(welcome_len, lim.control);

    // Nothing was committed: the group is still at epoch 0 with one member,
    // so the retry below is a first attempt, not a second commit.
    assert_eq!(epoch_of(alice), 0);
    assert_eq!(member_count_of(alice), 1);

    let (_commit, welcome) = add_member(alice, &bob_key_package);
    assert_eq!(epoch_of(alice), 1);
    assert_eq!(member_count_of(alice), 2);
    let group_id = join_group(bob, &welcome);
    assert_eq!(group_id, GROUP_ID);
}

#[test]
fn receive_with_insufficient_capacity_does_not_consume_the_message() {
    let lim = limits();
    let pair = pair_at_epoch_one();
    let ciphertext = seal(pair.alice, PLAINTEXT);

    let mut small = vec![0xAAu8; 8];
    let (mut kind, mut epoch, mut len) = (0u8, 0u64, 0usize);
    let rc = unsafe {
        e2ee_core_mls_receive(
            pair.bob,
            GROUP_ID.as_ptr(),
            GROUP_ID.len(),
            ciphertext.as_ptr(),
            ciphertext.len(),
            &mut kind,
            &mut epoch,
            small.as_mut_ptr(),
            small.len(),
            &mut len,
        )
    };
    assert_eq!(rc, E2EE_ERR_BUFFER_TOO_SMALL);
    assert_eq!(len, lim.plaintext, "the required capacity is reported");
    assert_eq!(kind, 0);
    assert!(small.iter().all(|byte| *byte == 0), "the buffer is wiped");

    // The message was not consumed: the retry still decrypts it.
    let (kind, _epoch, plaintext) = receive(pair.bob, &ciphertext);
    assert_eq!(kind, 1);
    assert_eq!(plaintext, PLAINTEXT);
}

#[test]
fn state_export_round_trip_restores_a_working_device() {
    let lim = limits();
    let pair = pair_at_epoch_one();

    let mut state = vec![0u8; lim.control];
    let mut len = 0usize;
    let rc =
        unsafe { e2ee_core_mls_state_export(pair.bob, state.as_mut_ptr(), state.len(), &mut len) };
    assert_eq!(rc, E2EE_ERR_OK, "state export");
    state.truncate(len);
    assert!(!state.is_empty());

    // A pure read: a second export produces the same bytes.
    let mut again = vec![0u8; lim.control];
    let mut again_len = 0usize;
    let rc = unsafe {
        e2ee_core_mls_state_export(pair.bob, again.as_mut_ptr(), again.len(), &mut again_len)
    };
    assert_eq!(rc, E2EE_ERR_OK);
    again.truncate(again_len);
    assert_eq!(state, again, "exporting must not consume state");

    let mut restored = 0u64;
    let rc = unsafe {
        e2ee_core_mls_device_create_from_state(state.as_ptr(), state.len(), &mut restored)
    };
    assert_eq!(rc, E2EE_ERR_OK, "restore from state");
    assert_ne!(restored, 0);
    assert_eq!(epoch_of(restored), 1);

    let ciphertext = seal(pair.alice, PLAINTEXT);
    let (kind, _epoch, plaintext) = receive(restored, &ciphertext);
    assert_eq!(kind, 1);
    assert_eq!(plaintext, PLAINTEXT);

    assert_eq!(
        unsafe { e2ee_core_mls_device_release(restored) },
        E2EE_ERR_OK
    );
}

#[test]
fn key_package_identity_matches_the_generating_device() {
    let lim = limits();
    let bob = new_device(b"bob");
    let bob_key_package = key_package(bob);

    let mut identity = vec![0u8; lim.identity];
    let mut signature_key = vec![0u8; 128];
    let (mut identity_len, mut signature_key_len) = (0usize, 0usize);
    let rc = unsafe {
        e2ee_core_mls_key_package_identity(
            bob_key_package.as_ptr(),
            bob_key_package.len(),
            identity.as_mut_ptr(),
            identity.len(),
            &mut identity_len,
            signature_key.as_mut_ptr(),
            signature_key.len(),
            &mut signature_key_len,
        )
    };
    assert_eq!(rc, E2EE_ERR_OK, "key package identity");
    assert_eq!(&identity[..identity_len], b"bob");

    let mut device_key = vec![0u8; 128];
    let mut device_key_len = 0usize;
    let rc = unsafe {
        e2ee_core_mls_signature_public_key(
            bob,
            device_key.as_mut_ptr(),
            device_key.len(),
            &mut device_key_len,
        )
    };
    assert_eq!(rc, E2EE_ERR_OK, "signature public key");
    assert_eq!(
        &signature_key[..signature_key_len],
        &device_key[..device_key_len],
        "the KeyPackage must carry the device signature key"
    );

    let garbage = b"not a key package at all";
    let rc = unsafe {
        e2ee_core_mls_key_package_identity(
            garbage.as_ptr(),
            garbage.len(),
            identity.as_mut_ptr(),
            identity.len(),
            &mut identity_len,
            signature_key.as_mut_ptr(),
            signature_key.len(),
            &mut signature_key_len,
        )
    };
    assert_eq!(rc, E2EE_ERR_MLS_INVALID_MESSAGE);
    assert_eq!(identity_len, 0);
    assert_eq!(signature_key_len, 0);
}

#[test]
fn tampered_ciphertext_is_rejected_and_the_output_buffer_is_wiped() {
    let lim = limits();
    let pair = pair_at_epoch_one();
    let mut ciphertext = seal(pair.alice, PLAINTEXT);
    let last = ciphertext.len() - 1;
    ciphertext[last] ^= 0x01;

    let mut out = vec![0xAAu8; lim.plaintext];
    let (mut kind, mut epoch, mut len) = (0u8, 0u64, 0usize);
    let rc = unsafe {
        e2ee_core_mls_receive(
            pair.bob,
            GROUP_ID.as_ptr(),
            GROUP_ID.len(),
            ciphertext.as_ptr(),
            ciphertext.len(),
            &mut kind,
            &mut epoch,
            out.as_mut_ptr(),
            out.len(),
            &mut len,
        )
    };
    assert_eq!(rc, E2EE_ERR_MLS_MESSAGE_REJECTED);
    assert_eq!(kind, 0);
    assert_eq!(epoch, 0);
    assert_eq!(len, 0);
    assert!(
        out.iter().all(|byte| *byte == 0),
        "a rejected message must leave no bytes behind"
    );
}

#[test]
fn seal_rejects_a_plaintext_above_the_limit_without_touching_state() {
    let lim = limits();
    let alice = new_device(b"alice");
    create_group(alice);

    let oversized = vec![0u8; lim.plaintext + 1];
    let mut out = vec![0u8; lim.control];
    let mut len = 0usize;
    let rc = unsafe {
        e2ee_core_mls_seal(
            alice,
            GROUP_ID.as_ptr(),
            GROUP_ID.len(),
            oversized.as_ptr(),
            oversized.len(),
            out.as_mut_ptr(),
            out.len(),
            &mut len,
        )
    };
    assert_eq!(rc, E2EE_ERR_MLS_LIMIT_EXCEEDED);
    assert_eq!(len, 0);
    assert_eq!(epoch_of(alice), 0);
}

#[test]
fn removed_member_cannot_decrypt_a_new_epoch_message_over_the_abi() {
    let lim = limits();
    let pair = pair_at_epoch_one();

    let mut commit = vec![0u8; lim.control];
    let mut commit_len = 0usize;
    let rc = unsafe {
        e2ee_core_mls_remove_member(
            pair.alice,
            GROUP_ID.as_ptr(),
            GROUP_ID.len(),
            b"bob".as_ptr(),
            b"bob".len(),
            commit.as_mut_ptr(),
            commit.len(),
            &mut commit_len,
        )
    };
    assert_eq!(rc, E2EE_ERR_OK, "remove member");
    assert_eq!(epoch_of(pair.alice), 2);

    let ciphertext = seal(pair.alice, b"epoch two secret");
    let mut out = vec![0u8; lim.plaintext];
    let (mut kind, mut epoch, mut len) = (0u8, 0u64, 0usize);
    let rc = unsafe {
        e2ee_core_mls_receive(
            pair.bob,
            GROUP_ID.as_ptr(),
            GROUP_ID.len(),
            ciphertext.as_ptr(),
            ciphertext.len(),
            &mut kind,
            &mut epoch,
            out.as_mut_ptr(),
            out.len(),
            &mut len,
        )
    };
    assert_eq!(rc, E2EE_ERR_MLS_MESSAGE_REJECTED);
    assert_eq!(len, 0);
}

/// Reads the member identities of `GROUP_ID`.
///
/// Reading is a pure read, so a refused call is retried once with the
/// capacity it reports.
fn member_identities_of(handle: u64) -> Vec<Vec<u8>> {
    let mut buf = vec![0u8; 1024];
    let mut len = 0usize;
    let mut rc = unsafe {
        e2ee_core_mls_member_identities(
            handle,
            GROUP_ID.as_ptr(),
            GROUP_ID.len(),
            buf.as_mut_ptr(),
            buf.len(),
            &mut len,
        )
    };
    if rc == E2EE_ERR_BUFFER_TOO_SMALL {
        assert!(
            len > buf.len(),
            "a refused read must report the required length"
        );
        buf = vec![0u8; len];
        rc = unsafe {
            e2ee_core_mls_member_identities(
                handle,
                GROUP_ID.as_ptr(),
                GROUP_ID.len(),
                buf.as_mut_ptr(),
                buf.len(),
                &mut len,
            )
        };
    }
    assert_eq!(rc, E2EE_ERR_OK, "member identities");
    buf.truncate(len);
    decode_member_identities(&buf)
}

fn decode_member_identities(encoded: &[u8]) -> Vec<Vec<u8>> {
    assert!(encoded.len() >= 4, "the encoding starts with a count");
    let count = u32::from_be_bytes([encoded[0], encoded[1], encoded[2], encoded[3]]) as usize;
    let mut rest = &encoded[4..];
    let mut identities = Vec::with_capacity(count);
    for _ in 0..count {
        assert!(rest.len() >= 4, "every entry starts with a length");
        let len = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
        rest = &rest[4..];
        assert!(rest.len() >= len, "an entry claims more bytes than it has");
        identities.push(rest[..len].to_vec());
        rest = &rest[len..];
    }
    assert!(rest.is_empty(), "the encoding carries trailing bytes");
    identities
}

#[test]
fn member_identities_name_every_member_of_the_group() {
    let pair = pair_at_epoch_one();
    let expected = vec![b"alice".to_vec(), b"bob".to_vec()];
    assert_eq!(member_identities_of(pair.alice), expected);
    assert_eq!(member_identities_of(pair.bob), expected);
}

#[test]
fn member_identities_of_an_unknown_group_are_refused() {
    let alice = new_device(b"alice");
    let mut buf = vec![0u8; 1024];
    let mut len = 0usize;
    let rc = unsafe {
        e2ee_core_mls_member_identities(
            alice,
            GROUP_ID.as_ptr(),
            GROUP_ID.len(),
            buf.as_mut_ptr(),
            buf.len(),
            &mut len,
        )
    };
    assert_eq!(rc, E2EE_ERR_MLS_GROUP_NOT_FOUND);
    assert_eq!(len, 0, "a refused read reports no length");
}

#[test]
fn a_refused_member_identities_read_can_be_retried() {
    let pair = pair_at_epoch_one();
    let mut small = vec![0u8; 4];
    let mut len = 0usize;
    let rc = unsafe {
        e2ee_core_mls_member_identities(
            pair.alice,
            GROUP_ID.as_ptr(),
            GROUP_ID.len(),
            small.as_mut_ptr(),
            small.len(),
            &mut len,
        )
    };
    assert_eq!(rc, E2EE_ERR_BUFFER_TOO_SMALL);
    assert!(len > small.len(), "the required capacity is reported");

    let mut exact = vec![0u8; len];
    let mut exact_len = 0usize;
    let rc = unsafe {
        e2ee_core_mls_member_identities(
            pair.alice,
            GROUP_ID.as_ptr(),
            GROUP_ID.len(),
            exact.as_mut_ptr(),
            exact.len(),
            &mut exact_len,
        )
    };
    assert_eq!(rc, E2EE_ERR_OK);
    assert_eq!(exact_len, len);
    assert_eq!(
        decode_member_identities(&exact[..exact_len]),
        member_identities_of(pair.alice)
    );
    // Reading consumes nothing: the group is unchanged.
    assert_eq!(epoch_of(pair.alice), 1);
    assert_eq!(member_count_of(pair.alice), 2);
}

#[test]
fn a_removed_member_leaves_the_identity_list() {
    let lim = limits();
    let pair = pair_at_epoch_one();

    let mut commit = vec![0u8; lim.control];
    let mut commit_len = 0usize;
    let rc = unsafe {
        e2ee_core_mls_remove_member(
            pair.alice,
            GROUP_ID.as_ptr(),
            GROUP_ID.len(),
            b"bob".as_ptr(),
            b"bob".len(),
            commit.as_mut_ptr(),
            commit.len(),
            &mut commit_len,
        )
    };
    assert_eq!(rc, E2EE_ERR_OK, "remove member");

    assert_eq!(member_identities_of(pair.alice), vec![b"alice".to_vec()]);
    assert_eq!(member_count_of(pair.alice), 1);
}
