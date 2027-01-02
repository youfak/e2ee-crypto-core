//! Persistence of the Signal 1:1 protocol state across a restart (KI-194).
//!
//! These tests run against the real pinned libsignal-protocol crate. Nothing
//! is mocked: every round trip below performs real PQXDH key agreement, real
//! Triple Ratchet steps and real signature verification.

#![cfg(not(target_arch = "wasm32"))]

use std::time::{Duration, SystemTime};

use e2ee_crypto_core::signal::{SignalDevice, SignalError, SignalMessageKind};
use e2ee_crypto_core::signal_store::{PersistentKyberPreKeyStore, PersistentProtocolStore};
use libsignal_protocol::{
    IdentityKeyPair, KyberPreKeyId, PublicKey, SignedPreKeyId,
};

fn now() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(1_790_000_000)
}

fn device(name: &str, device_id: u32, registration_id: u32) -> SignalDevice {
    SignalDevice::new(name, device_id, registration_id).expect("signal device")
}

#[test]
fn a_restarted_pair_keeps_its_identity_and_its_conversation() {
    let mut alice = device("alice", 1, 1001);
    let mut bob = device("bob", 1, 2002);
    let alice_address = alice.address().clone();
    let bob_address = bob.address().clone();

    let bundle = bob
        .generate_pre_key_bundle(now(), 1, 2, 3)
        .expect("pre key bundle");
    alice
        .initiate_session(&bob_address, &bundle, now())
        .expect("initiate session");

    let first = alice.seal(&bob_address, b"one", now()).expect("alice seal 1");
    assert_eq!(first.kind(), SignalMessageKind::PreKey);
    assert_eq!(bob.open(&alice_address, &first).expect("bob open 1"), b"one");

    let reply = bob.seal(&alice_address, b"two", now()).expect("bob seal");
    assert_eq!(reply.kind(), SignalMessageKind::Whisper);
    assert_eq!(alice.open(&bob_address, &reply).expect("alice open"), b"two");

    let alice_identity = alice.identity_public_key().expect("alice identity");
    let bob_identity = bob.identity_public_key().expect("bob identity");
    let alice_state = alice.export_state().expect("alice state");
    let bob_state = bob.export_state().expect("bob state");

    // The application restarts: every in-memory value is gone.
    drop(alice);
    drop(bob);

    let mut alice = SignalDevice::from_state("alice", 1, &alice_state).expect("alice restore");
    let mut bob = SignalDevice::from_state("bob", 1, &bob_state).expect("bob restore");

    // The identity a device already published to the directory must not change.
    assert_eq!(
        alice.identity_public_key().expect("alice identity 2"),
        alice_identity
    );
    assert_eq!(
        bob.identity_public_key().expect("bob identity 2"),
        bob_identity
    );

    // The conversation survives, and so does the fact that it is acknowledged.
    assert!(alice.has_session(&bob_address).expect("alice session"));
    assert!(bob.has_session(&alice_address).expect("bob session"));

    let third = alice.seal(&bob_address, b"three", now()).expect("alice seal 3");
    assert_eq!(third.kind(), SignalMessageKind::Whisper);
    assert_eq!(bob.open(&alice_address, &third).expect("bob open 3"), b"three");

    let fourth = bob.seal(&alice_address, b"four", now()).expect("bob seal 4");
    assert_eq!(fourth.kind(), SignalMessageKind::Whisper);
    assert_eq!(alice.open(&bob_address, &fourth).expect("alice open 4"), b"four");
}

#[test]
fn a_restarted_device_still_answers_a_bundle_it_published_before_the_restart() {
    let mut alice = device("alice", 1, 1001);
    let mut bob = device("bob", 1, 2002);
    let alice_address = alice.address().clone();
    let bob_address = bob.address().clone();

    let bundle = bob
        .generate_pre_key_bundle(now(), 1, 2, 3)
        .expect("pre key bundle");
    let bob_state = bob.export_state().expect("bob state");
    drop(bob);

    let mut bob = SignalDevice::from_state("bob", 1, &bob_state).expect("bob restore");

    // The bundle was published before the restart; the private pre-key records
    // behind it must still exist afterwards.
    alice
        .initiate_session(&bob_address, &bundle, now())
        .expect("initiate session");
    let sealed = alice
        .seal(&bob_address, b"after the restart", now())
        .expect("alice seal");
    assert_eq!(sealed.kind(), SignalMessageKind::PreKey);
    assert_eq!(
        bob.open(&alice_address, &sealed).expect("bob open"),
        b"after the restart"
    );
}

#[test]
fn a_message_already_opened_is_not_accepted_again_after_a_restart() {
    let mut alice = device("alice", 1, 1001);
    let mut bob = device("bob", 1, 2002);
    let alice_address = alice.address().clone();
    let bob_address = bob.address().clone();

    let bundle = bob
        .generate_pre_key_bundle(now(), 1, 2, 3)
        .expect("pre key bundle");
    alice
        .initiate_session(&bob_address, &bundle, now())
        .expect("initiate session");
    let first = alice.seal(&bob_address, b"one", now()).expect("alice seal");
    assert_eq!(bob.open(&alice_address, &first).expect("bob open"), b"one");

    let bob_state = bob.export_state().expect("bob state");
    drop(bob);
    let mut bob = SignalDevice::from_state("bob", 1, &bob_state).expect("bob restore");

    // The ratchet already consumed that message key; a replay must fail.
    assert!(bob.open(&alice_address, &first).is_err());
}

#[test]
fn a_kyber_base_key_replay_is_refused_after_a_restart() {
    let bob = device("bob", 1, 2002);
    let identity_bytes = bob.identity_public_key().expect("identity");
    let base_key = PublicKey::deserialize(&identity_bytes).expect("base key");

    let mut store = PersistentKyberPreKeyStore::new();
    store
        .mark_used(KyberPreKeyId::from(7), SignedPreKeyId::from(9), &base_key)
        .expect("first use");
    assert!(store
        .mark_used(KyberPreKeyId::from(7), SignedPreKeyId::from(9), &base_key)
        .is_err());

    let identity = IdentityKeyPair::try_from(
        bob.serialize_identity_key_pair()
            .expect("identity key pair")
            .as_slice(),
    )
    .expect("identity key pair");
    let mut protocol_store = PersistentProtocolStore::new(identity, 4242);
    protocol_store.kyber_pre_key_store = store;
    let blob = protocol_store.encode("alice", 1).expect("encode");

    let mut restored = PersistentProtocolStore::decode("alice", 1, &blob).expect("decode");
    assert!(restored
        .kyber_pre_key_store
        .mark_used(KyberPreKeyId::from(7), SignedPreKeyId::from(9), &base_key)
        .is_err());
}

#[test]
fn a_malformed_state_blob_is_refused() {
    let bob = device("bob", 1, 2002);
    let blob = bob.export_state().expect("bob state");

    // A blob bound to another address must not load into this device.
    assert!(matches!(
        SignalDevice::from_state("carol", 1, &blob),
        Err(SignalError::InvalidState)
    ));
    assert!(matches!(
        SignalDevice::from_state("bob", 2, &blob),
        Err(SignalError::InvalidState)
    ));

    // A wrong version byte is refused.
    let mut wrong_version = blob.clone();
    wrong_version[0] ^= 0xFF;
    assert!(matches!(
        SignalDevice::from_state("bob", 1, &wrong_version),
        Err(SignalError::InvalidState)
    ));

    // Trailing bytes are refused rather than ignored.
    let mut trailing = blob.clone();
    trailing.push(0);
    assert!(matches!(
        SignalDevice::from_state("bob", 1, &trailing),
        Err(SignalError::InvalidState)
    ));

    // A truncated blob is refused.
    assert!(matches!(
        SignalDevice::from_state("bob", 1, &blob[..blob.len() / 2]),
        Err(SignalError::InvalidState)
    ));

    assert!(matches!(
        SignalDevice::from_state("bob", 1, &[]),
        Err(SignalError::InvalidState)
    ));
}
