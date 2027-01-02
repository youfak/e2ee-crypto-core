//! Persistent MLS (RFC 9420) device state: snapshot export, restore and the
//! invariants a restored device must keep.
//!
//! Every test runs against the real pinned openmls crate. Nothing is ignored
//! or skipped, and no test asserts on a mock.

#![cfg(not(target_arch = "wasm32"))]

use e2ee_crypto_core::mls::{MlsDevice, MlsError, MlsKeyPackage, MlsReceived};

const GROUP_ID: &[u8] = b"group-1";

fn device(name: &[u8]) -> MlsDevice {
    MlsDevice::new(name).expect("create mls device")
}

fn key_package(device: &MlsDevice) -> MlsKeyPackage {
    device.generate_key_package().expect("generate key package")
}

fn expect_application(received: MlsReceived) -> Vec<u8> {
    match received {
        MlsReceived::Application(plaintext) => plaintext,
        other => panic!("expected an application message, got {other:?}"),
    }
}

fn expect_commit_epoch(received: MlsReceived) -> u64 {
    match received {
        MlsReceived::CommitApplied { epoch } => epoch,
        other => panic!("expected a commit, got {other:?}"),
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

struct Pair {
    alice: MlsDevice,
    bob: MlsDevice,
}

/// Alice creates `group-1` at epoch 0 and adds Bob, who joins from Welcome.
/// Both end at epoch 1.
fn pair_at_epoch_one() -> Pair {
    let mut alice = device(b"alice");
    let mut bob = device(b"bob");
    let bob_key_package = key_package(&bob);
    alice.create_group(GROUP_ID).expect("create group");
    let added = alice
        .add_member(GROUP_ID, &bob_key_package)
        .expect("add bob");
    let group = bob.join_group(added.welcome()).expect("bob joins");
    assert_eq!(group, GROUP_ID);
    Pair { alice, bob }
}

#[test]
fn snapshot_round_trip_restores_identity_signature_key_and_groups() {
    let pair = pair_at_epoch_one();

    let snapshot = pair.bob.snapshot().expect("bob snapshot");
    assert!(!snapshot.is_empty(), "a snapshot must carry state");

    let restored = MlsDevice::from_snapshot(&snapshot).expect("restore bob");
    assert_eq!(restored.identity(), pair.bob.identity());
    assert_eq!(
        restored.signature_public_key(),
        pair.bob.signature_public_key()
    );
    assert_eq!(restored.group_ids(), vec![GROUP_ID.to_vec()]);
    assert_eq!(restored.epoch(GROUP_ID).expect("epoch"), 1);
    assert_eq!(restored.member_count(GROUP_ID).expect("members"), 2);
    assert_eq!(
        restored.member_identities(GROUP_ID).expect("identities"),
        vec![b"alice".to_vec(), b"bob".to_vec()]
    );
}

#[test]
fn restored_device_continues_an_existing_group() {
    let mut pair = pair_at_epoch_one();
    let snapshot = pair.alice.snapshot().expect("alice snapshot");
    let mut restored = MlsDevice::from_snapshot(&snapshot).expect("restore alice");

    let from_restored = restored
        .seal(GROUP_ID, b"after restart")
        .expect("restored device seals");
    assert_eq!(
        expect_application(
            pair.bob
                .receive(GROUP_ID, &from_restored)
                .expect("bob receives")
        ),
        b"after restart"
    );

    let from_bob = pair
        .bob
        .seal(GROUP_ID, b"to the restored device")
        .expect("bob seals");
    assert_eq!(
        expect_application(
            restored
                .receive(GROUP_ID, &from_bob)
                .expect("restored device receives")
        ),
        b"to the restored device"
    );
}

#[test]
fn restored_device_joins_a_welcome_for_a_key_package_generated_before_the_restart() {
    let mut alice = device(b"alice");
    let bob = device(b"bob");
    let bob_key_package = key_package(&bob);

    // The snapshot is taken after the KeyPackage was generated and before it
    // is used: the private init key must survive the restart.
    let snapshot = bob.snapshot().expect("bob snapshot");
    let mut restored_bob = MlsDevice::from_snapshot(&snapshot).expect("restore bob");

    alice.create_group(GROUP_ID).expect("create group");
    let added = alice
        .add_member(GROUP_ID, &bob_key_package)
        .expect("add bob");
    let group = restored_bob
        .join_group(added.welcome())
        .expect("the restored device joins with its pre-restart KeyPackage");
    assert_eq!(group, GROUP_ID);

    let ciphertext = alice.seal(GROUP_ID, b"hello restored bob").expect("seal");
    assert_eq!(
        expect_application(
            restored_bob
                .receive(GROUP_ID, &ciphertext)
                .expect("restored bob receives")
        ),
        b"hello restored bob"
    );
}

#[test]
fn restored_device_applies_a_commit_and_reaches_the_same_epoch() {
    let mut pair = pair_at_epoch_one();
    let snapshot = pair.bob.snapshot().expect("bob snapshot");
    let mut restored_bob = MlsDevice::from_snapshot(&snapshot).expect("restore bob");

    let charlie = device(b"charlie");
    let added = pair
        .alice
        .add_member(GROUP_ID, &key_package(&charlie))
        .expect("add charlie");

    let applied = expect_commit_epoch(
        restored_bob
            .receive(GROUP_ID, added.commit())
            .expect("restored bob processes the commit"),
    );
    assert_eq!(applied, 2);
    assert_eq!(restored_bob.epoch(GROUP_ID).expect("epoch"), 2);
    assert_eq!(restored_bob.member_count(GROUP_ID).expect("members"), 3);
}

#[test]
fn restored_device_rejects_a_replayed_message() {
    let mut pair = pair_at_epoch_one();
    let ciphertext = pair
        .alice
        .seal(GROUP_ID, b"delivered once")
        .expect("alice seals");
    assert_eq!(
        expect_application(
            pair.bob
                .receive(GROUP_ID, &ciphertext)
                .expect("bob receives")
        ),
        b"delivered once"
    );

    let snapshot = pair.bob.snapshot().expect("bob snapshot");
    let mut restored = MlsDevice::from_snapshot(&snapshot).expect("restore bob");

    let err = restored
        .receive(GROUP_ID, &ciphertext)
        .expect_err("a replayed message must not decrypt after a restart");
    assert_eq!(err, MlsError::MessageRejected);
}

#[test]
fn snapshot_never_contains_application_plaintext() {
    let mut pair = pair_at_epoch_one();
    pair.alice
        .seal(GROUP_ID, b"SNAPSHOT-PLAINTEXT-MARKER")
        .expect("alice seals");
    pair.bob
        .receive(
            GROUP_ID,
            &pair.alice.seal(GROUP_ID, b"received").expect("seal"),
        )
        .ok();

    let snapshot = pair.alice.snapshot().expect("alice snapshot");
    assert!(
        !contains(&snapshot, b"SNAPSHOT-PLAINTEXT-MARKER"),
        "a snapshot must never carry application plaintext"
    );
}

#[test]
fn truncated_snapshot_is_rejected() {
    let pair = pair_at_epoch_one();
    let snapshot = pair.bob.snapshot().expect("bob snapshot");
    assert!(
        snapshot.len() > 8,
        "snapshot must be longer than its header"
    );

    for cut in [1usize, 4, 6, snapshot.len() / 2, snapshot.len() - 1] {
        let err = MlsDevice::from_snapshot(&snapshot[..cut])
            .expect_err("a truncated snapshot must be rejected");
        assert_eq!(err, MlsError::InvalidState, "cut at {cut}");
    }
}

#[test]
fn snapshot_with_trailing_bytes_is_rejected() {
    let pair = pair_at_epoch_one();
    let mut snapshot = pair.bob.snapshot().expect("bob snapshot");
    snapshot.push(0x00);

    let err = MlsDevice::from_snapshot(&snapshot)
        .expect_err("a snapshot with trailing bytes must be rejected");
    assert_eq!(err, MlsError::InvalidState);
}

#[test]
fn empty_and_garbage_snapshots_are_rejected() {
    for bytes in [&b""[..], &b"not a snapshot at all"[..]] {
        let err = MlsDevice::from_snapshot(bytes)
            .expect_err("a snapshot that is not a snapshot must be rejected");
        assert_eq!(err, MlsError::InvalidState);
    }
}

#[test]
fn stale_restored_copy_cannot_decrypt_a_newer_epoch_message() {
    let mut pair = pair_at_epoch_one();
    let stale_snapshot = pair.bob.snapshot().expect("bob snapshot");
    let mut stale_bob = MlsDevice::from_snapshot(&stale_snapshot).expect("restore bob");

    let charlie = device(b"charlie");
    let added = pair
        .alice
        .add_member(GROUP_ID, &key_package(&charlie))
        .expect("add charlie");
    assert_eq!(
        expect_commit_epoch(
            pair.bob
                .receive(GROUP_ID, added.commit())
                .expect("bob processes the commit")
        ),
        2
    );

    let ciphertext = pair
        .alice
        .seal(GROUP_ID, b"epoch two secret")
        .expect("alice seals at epoch two");

    assert_eq!(stale_bob.epoch(GROUP_ID).expect("stale epoch"), 1);
    let err = stale_bob
        .receive(GROUP_ID, &ciphertext)
        .expect_err("a stale restored copy must not decrypt a newer epoch");
    assert_eq!(err, MlsError::MessageRejected);
}

#[test]
fn snapshot_of_a_device_without_groups_restores_cleanly() {
    let bob = device(b"bob");
    let snapshot = bob.snapshot().expect("bob snapshot");
    let mut restored = MlsDevice::from_snapshot(&snapshot).expect("restore bob");

    assert_eq!(restored.identity(), b"bob");
    assert!(restored.group_ids().is_empty());

    let mut alice = device(b"alice");
    alice.create_group(GROUP_ID).expect("create group");
    let added = alice
        .add_member(GROUP_ID, &key_package(&restored))
        .expect("add the restored device");
    let group = restored
        .join_group(added.welcome())
        .expect("the restored device joins");
    assert_eq!(group, GROUP_ID);
}
