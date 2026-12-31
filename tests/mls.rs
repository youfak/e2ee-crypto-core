//! In-memory MLS (RFC 9420) group core: native-only behavioural and negative
//! tests.
//!
//! Every test runs against the real pinned openmls crate with its in-memory
//! provider; nothing is ignored or skipped.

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
    assert_eq!(alice.epoch(GROUP_ID).expect("alice epoch"), 1);
    assert_eq!(bob.epoch(GROUP_ID).expect("bob epoch"), 1);
    Pair { alice, bob }
}

#[test]
fn key_package_carries_device_identity_and_signature_key() {
    let bob = device(b"bob");
    let key_package = key_package(&bob);
    assert_eq!(key_package.identity(), &b"bob"[..]);
    assert_eq!(
        key_package.signature_public_key(),
        bob.signature_public_key()
    );
    assert_eq!(bob.signature_public_key().len(), 32);
    assert!(!key_package
        .to_bytes()
        .expect("serialize key package")
        .is_empty());
}

#[test]
fn creating_a_group_starts_at_epoch_zero() {
    let mut alice = device(b"alice");
    alice.create_group(GROUP_ID).expect("create group");
    assert_eq!(alice.epoch(GROUP_ID).expect("epoch"), 0);
}

#[test]
fn welcome_lets_a_new_member_decrypt_messages_after_joining() {
    let mut pair = pair_at_epoch_one();
    let ciphertext = pair
        .alice
        .seal(GROUP_ID, b"hello after join")
        .expect("seal");
    let plaintext = expect_application(pair.bob.receive(GROUP_ID, &ciphertext).expect("receive"));
    assert_eq!(plaintext, b"hello after join");
}

#[test]
fn adding_a_member_advances_the_epoch() {
    let mut alice = device(b"alice");
    let mut bob = device(b"bob");
    let bob_key_package = key_package(&bob);
    alice.create_group(GROUP_ID).expect("create group");
    let added = alice
        .add_member(GROUP_ID, &bob_key_package)
        .expect("add bob");
    assert_eq!(alice.epoch(GROUP_ID).expect("alice epoch"), 1);
    assert!(!added.commit().is_empty());
    let group = bob.join_group(added.welcome()).expect("bob joins");
    assert_eq!(bob.epoch(&group).expect("bob epoch"), 1);
}

#[test]
fn removing_a_member_advances_the_epoch() {
    let mut pair = pair_at_epoch_one();
    let commit = pair
        .alice
        .remove_member(GROUP_ID, b"bob")
        .expect("remove bob");
    assert_eq!(pair.alice.epoch(GROUP_ID).expect("epoch"), 2);
    assert!(!commit.is_empty());
}

#[test]
fn application_messages_round_trip_in_both_directions_within_one_epoch() {
    let mut pair = pair_at_epoch_one();
    let epoch = pair.alice.epoch(GROUP_ID).expect("epoch");

    let from_alice = pair
        .alice
        .seal(GROUP_ID, b"from alice")
        .expect("alice seal");
    let received = pair
        .bob
        .receive(GROUP_ID, &from_alice)
        .expect("bob receive");
    assert_eq!(expect_application(received), b"from alice");

    let from_bob = pair.bob.seal(GROUP_ID, b"from bob").expect("bob seal");
    let received = pair
        .alice
        .receive(GROUP_ID, &from_bob)
        .expect("alice receive");
    assert_eq!(expect_application(received), b"from bob");

    assert_eq!(pair.alice.epoch(GROUP_ID).expect("epoch"), epoch);
}

#[test]
fn member_update_keeps_messaging_working() {
    let mut pair = pair_at_epoch_one();

    let commit = pair.bob.update(GROUP_ID).expect("bob self update");
    assert_eq!(pair.bob.epoch(GROUP_ID).expect("bob epoch"), 2);

    let applied = expect_commit_epoch(pair.alice.receive(GROUP_ID, &commit).expect("alice commit"));
    assert_eq!(applied, 2);
    assert_eq!(pair.alice.epoch(GROUP_ID).expect("alice epoch"), 2);

    let from_alice = pair
        .alice
        .seal(GROUP_ID, b"after update from alice")
        .expect("alice seal");
    let received = pair
        .bob
        .receive(GROUP_ID, &from_alice)
        .expect("bob receive");
    assert_eq!(expect_application(received), b"after update from alice");

    let from_bob = pair
        .bob
        .seal(GROUP_ID, b"after update from bob")
        .expect("bob seal");
    let received = pair
        .alice
        .receive(GROUP_ID, &from_bob)
        .expect("alice receive");
    assert_eq!(expect_application(received), b"after update from bob");
}

#[test]
fn removed_member_cannot_decrypt_a_new_epoch_message() {
    let mut pair = pair_at_epoch_one();
    pair.alice
        .remove_member(GROUP_ID, b"bob")
        .expect("remove bob");

    let ciphertext = pair
        .alice
        .seal(GROUP_ID, b"epoch two secret")
        .expect("seal");
    let err = pair
        .bob
        .receive(GROUP_ID, &ciphertext)
        .expect_err("removed member must not decrypt the new epoch message");
    assert_eq!(err, MlsError::MessageRejected);
}

#[test]
fn removed_member_ciphertext_is_rejected_by_the_group() {
    let mut pair = pair_at_epoch_one();
    pair.alice
        .remove_member(GROUP_ID, b"bob")
        .expect("remove bob");

    let stale = pair
        .bob
        .seal(GROUP_ID, b"stale message from a removed member")
        .expect("removed member still has its old local state");
    let err = pair
        .alice
        .receive(GROUP_ID, &stale)
        .expect_err("the group must reject ciphertext from a removed member");
    assert_eq!(err, MlsError::MessageRejected);
}

#[test]
fn new_member_cannot_decrypt_pre_join_history() {
    let mut alice = device(b"alice");
    let mut bob = device(b"bob");
    let bob_key_package = key_package(&bob);

    alice.create_group(GROUP_ID).expect("create group");
    let history = alice
        .seal(GROUP_ID, b"before bob joined")
        .expect("seal history");
    let added = alice
        .add_member(GROUP_ID, &bob_key_package)
        .expect("add bob");
    let group = bob.join_group(added.welcome()).expect("bob joins");

    let err = bob
        .receive(&group, &history)
        .expect_err("a new member must not decrypt pre-join history");
    assert_eq!(err, MlsError::MessageRejected);
}

#[test]
fn tampered_ciphertext_is_rejected() {
    let mut pair = pair_at_epoch_one();
    let mut ciphertext = pair
        .alice
        .seal(GROUP_ID, b"integrity protected")
        .expect("seal");
    let last = ciphertext.len() - 1;
    ciphertext[last] ^= 0x01;

    let err = pair
        .bob
        .receive(GROUP_ID, &ciphertext)
        .expect_err("tampered ciphertext must be rejected");
    assert_eq!(err, MlsError::MessageRejected);
}

#[test]
fn replayed_old_epoch_ciphertext_is_rejected() {
    let mut pair = pair_at_epoch_one();
    let old_epoch_ciphertext = pair
        .alice
        .seal(GROUP_ID, b"stale epoch one message")
        .expect("seal at epoch one");

    let charlie = device(b"charlie");
    let charlie_key_package = key_package(&charlie);
    let added = pair
        .alice
        .add_member(GROUP_ID, &charlie_key_package)
        .expect("add charlie");
    assert_eq!(pair.alice.epoch(GROUP_ID).expect("alice epoch"), 2);

    let applied = expect_commit_epoch(
        pair.bob
            .receive(GROUP_ID, added.commit())
            .expect("bob commit"),
    );
    assert_eq!(applied, 2);

    let err = pair
        .bob
        .receive(GROUP_ID, &old_epoch_ciphertext)
        .expect_err("old epoch ciphertext must be rejected in the new epoch");
    assert_eq!(err, MlsError::MessageRejected);
}

#[test]
fn message_for_a_different_group_id_is_rejected() {
    let mut pair = pair_at_epoch_one();

    let mut outsider = device(b"outsider");
    outsider
        .create_group(b"group-2")
        .expect("create other group");
    let other_group_ciphertext = outsider
        .seal(b"group-2", b"meant for another group")
        .expect("seal");

    let err = pair
        .bob
        .receive(GROUP_ID, &other_group_ciphertext)
        .expect_err("a message for another group id must be rejected");
    assert_eq!(err, MlsError::MessageRejected);
}

#[test]
fn ciphertext_from_a_non_member_is_rejected() {
    let mut pair = pair_at_epoch_one();

    // Mallory was never a member of `group-1`. She builds an unrelated group
    // that reuses the same group id and seals a message in it.
    let mut mallory = device(b"mallory");
    mallory
        .create_group(GROUP_ID)
        .expect("mallory creates an unrelated group with the same id");
    let forged = mallory
        .seal(GROUP_ID, b"forged by an outsider")
        .expect("seal");

    let err = pair
        .alice
        .receive(GROUP_ID, &forged)
        .expect_err("ciphertext from a non-member must be rejected");
    assert_eq!(err, MlsError::MessageRejected);
}

#[test]
fn malformed_message_bytes_are_rejected() {
    let mut pair = pair_at_epoch_one();
    let err = pair
        .bob
        .receive(GROUP_ID, b"this is not an mls message")
        .expect_err("malformed input must be rejected");
    assert_eq!(err, MlsError::MalformedMessage);
}

#[test]
fn welcome_for_another_device_is_rejected() {
    let mut alice = device(b"alice");
    let bob = device(b"bob");
    let bob_key_package = key_package(&bob);
    alice.create_group(GROUP_ID).expect("create group");
    let added = alice
        .add_member(GROUP_ID, &bob_key_package)
        .expect("add bob");

    let mut mallory = device(b"mallory");
    let err = mallory
        .join_group(added.welcome())
        .expect_err("a device without the matching KeyPackage must not join");
    assert_eq!(err, MlsError::InvalidWelcome);
}

struct Triple {
    alice: MlsDevice,
    bob: MlsDevice,
    charlie: MlsDevice,
}

/// Alice creates `group-1`, adds Bob (who joins from Welcome at epoch 1), then
/// adds Charlie (epoch 2). Bob processes the add-Charlie Commit, so all three
/// devices hold the same epoch 2 state with membership
/// `{alice, bob, charlie}`.
fn triple_at_epoch_two() -> Triple {
    let mut alice = device(b"alice");
    let mut bob = device(b"bob");
    let mut charlie = device(b"charlie");

    alice.create_group(GROUP_ID).expect("create group");

    let bob_key_package = key_package(&bob);
    let added_bob = alice
        .add_member(GROUP_ID, &bob_key_package)
        .expect("add bob");
    let group = bob.join_group(added_bob.welcome()).expect("bob joins");
    assert_eq!(group, GROUP_ID);

    let charlie_key_package = key_package(&charlie);
    let added_charlie = alice
        .add_member(GROUP_ID, &charlie_key_package)
        .expect("add charlie");

    let applied = expect_commit_epoch(
        bob.receive(GROUP_ID, added_charlie.commit())
            .expect("bob processes the add-charlie commit"),
    );
    assert_eq!(applied, 2);

    let group = charlie
        .join_group(added_charlie.welcome())
        .expect("charlie joins");
    assert_eq!(group, GROUP_ID);

    assert_eq!(alice.epoch(GROUP_ID).expect("alice epoch"), 2);
    assert_eq!(bob.epoch(GROUP_ID).expect("bob epoch"), 2);
    assert_eq!(charlie.epoch(GROUP_ID).expect("charlie epoch"), 2);
    assert_eq!(alice.member_count(GROUP_ID).expect("alice count"), 3);
    assert_eq!(bob.member_count(GROUP_ID).expect("bob count"), 3);
    assert_eq!(charlie.member_count(GROUP_ID).expect("charlie count"), 3);

    Triple {
        alice,
        bob,
        charlie,
    }
}

#[test]
fn removing_a_member_reduces_the_group_membership() {
    let mut triple = triple_at_epoch_two();

    assert_eq!(
        triple
            .alice
            .member_identities(GROUP_ID)
            .expect("identities"),
        vec![b"alice".to_vec(), b"bob".to_vec(), b"charlie".to_vec()]
    );

    let commit = triple
        .alice
        .remove_member(GROUP_ID, b"bob")
        .expect("remove bob");
    assert_eq!(triple.alice.epoch(GROUP_ID).expect("alice epoch"), 3);
    assert_eq!(triple.alice.member_count(GROUP_ID).expect("alice count"), 2);
    assert_eq!(
        triple
            .alice
            .member_identities(GROUP_ID)
            .expect("identities"),
        vec![b"alice".to_vec(), b"charlie".to_vec()]
    );

    // Bob and Charlie still hold their un-advanced local state until they
    // process the removal Commit.
    assert_eq!(triple.bob.member_count(GROUP_ID).expect("bob count"), 3);
    assert_eq!(triple.charlie.epoch(GROUP_ID).expect("charlie epoch"), 2);

    // Bob (the removed member) processes and merges his own removal Commit.
    let applied = expect_commit_epoch(
        triple
            .bob
            .receive(GROUP_ID, &commit)
            .expect("removed member can process the removal commit"),
    );
    assert_eq!(applied, 3);

    // Charlie, who remains a member, also merges the Commit and sees the
    // reduced membership.
    let applied = expect_commit_epoch(
        triple
            .charlie
            .receive(GROUP_ID, &commit)
            .expect("remaining member processes the removal commit"),
    );
    assert_eq!(applied, 3);
    assert_eq!(
        triple
            .charlie
            .member_count(GROUP_ID)
            .expect("charlie count"),
        2
    );
    assert_eq!(
        triple
            .charlie
            .member_identities(GROUP_ID)
            .expect("identities"),
        vec![b"alice".to_vec(), b"charlie".to_vec()]
    );
}

#[test]
fn removed_member_that_merged_its_removal_cannot_seal() {
    let mut triple = triple_at_epoch_two();
    let commit = triple
        .alice
        .remove_member(GROUP_ID, b"bob")
        .expect("remove bob");

    let applied = expect_commit_epoch(
        triple
            .bob
            .receive(GROUP_ID, &commit)
            .expect("removed member processes the removal commit"),
    );
    assert_eq!(applied, 3);
    assert_eq!(triple.bob.epoch(GROUP_ID).expect("bob epoch"), 3);

    let err = triple
        .bob
        .seal(GROUP_ID, b"message after being removed")
        .expect_err("a removed member must not seal after merging its removal");
    assert_eq!(err, MlsError::ProtocolFailure);
}

#[test]
fn removed_member_that_merged_its_removal_cannot_decrypt_new_epoch_messages() {
    let mut triple = triple_at_epoch_two();
    let commit = triple
        .alice
        .remove_member(GROUP_ID, b"bob")
        .expect("remove bob");

    let applied = expect_commit_epoch(
        triple
            .bob
            .receive(GROUP_ID, &commit)
            .expect("removed member processes the removal commit"),
    );
    assert_eq!(applied, 3);
    let applied = expect_commit_epoch(
        triple
            .charlie
            .receive(GROUP_ID, &commit)
            .expect("remaining member processes the removal commit"),
    );
    assert_eq!(applied, 3);

    let ciphertext = triple
        .alice
        .seal(GROUP_ID, b"epoch three secret")
        .expect("seal");

    // The same ciphertext is valid for a remaining member, so the rejection
    // below is caused by the removal and not by a malformed message.
    let plaintext = expect_application(
        triple
            .charlie
            .receive(GROUP_ID, &ciphertext)
            .expect("remaining member decrypts the new epoch message"),
    );
    assert_eq!(plaintext, b"epoch three secret");

    let err = triple
        .bob
        .receive(GROUP_ID, &ciphertext)
        .expect_err("a removed member must not decrypt new epoch messages");
    assert_eq!(err, MlsError::MessageRejected);
}
