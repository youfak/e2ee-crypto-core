//! Two-device round trip and negative behaviour for the Signal 1:1 adapter.
//!
//! These tests run against the real pinned libsignal-protocol crate with its
//! in-memory stores; nothing is ignored or skipped.

#![cfg(not(target_arch = "wasm32"))]

use std::time::{Duration, SystemTime};

use e2ee_crypto_core::signal::{
    ExportedPreKeyBundle, SealedSignalMessage, SignalDevice, SignalError, SignalMessageKind,
};

fn now() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(1_790_000_000)
}

fn device(name: &str, device_id: u32, registration_id: u32) -> SignalDevice {
    SignalDevice::new(name, device_id, registration_id).expect("signal device")
}

fn tamper_last_byte(mut bytes: Vec<u8>) -> Vec<u8> {
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;
    bytes
}

#[test]
fn two_in_memory_devices_round_trip() {
    let mut alice = device("alice", 1, 1001);
    let mut bob = device("bob", 1, 2002);
    let alice_address = alice.address().clone();
    let bob_address = bob.address().clone();

    // Bob publishes identity and pre-keys; Alice initiates from the bundle.
    let bundle = bob
        .generate_pre_key_bundle(now(), 1, 2, 3)
        .expect("pre key bundle");
    assert_eq!(bundle.device_id, 1);
    assert_eq!(bundle.registration_id, 2002);
    assert_eq!(
        bundle.identity_key,
        bob.identity_public_key().expect("identity")
    );

    alice
        .initiate_session(&bob_address, &bundle, now())
        .expect("initiate session");

    let plaintext = b"hello from alice to bob";
    let sealed = alice
        .seal(&bob_address, plaintext, now())
        .expect("alice seal");
    assert_eq!(sealed.kind(), SignalMessageKind::PreKey);

    // Receiver side: opening the PreKey message establishes Bob's session.
    let opened = bob.open(&alice_address, &sealed).expect("bob open");
    assert_eq!(opened, plaintext);

    let reply = b"reply from bob to alice";
    let sealed_reply = bob.seal(&alice_address, reply, now()).expect("bob seal");
    assert_eq!(sealed_reply.kind(), SignalMessageKind::Whisper);
    assert_eq!(
        alice.open(&bob_address, &sealed_reply).expect("alice open"),
        reply
    );

    // Once the session is acknowledged both directions continue as Whisper.
    let second = alice
        .seal(&bob_address, b"second message", now())
        .expect("alice seal 2");
    assert_eq!(second.kind(), SignalMessageKind::Whisper);
    assert_eq!(
        bob.open(&alice_address, &second).expect("bob open 2"),
        b"second message"
    );
}

#[test]
fn repeated_initiation_does_not_break_existing_conversation() {
    let mut alice = device("alice", 1, 1001);
    let mut bob = device("bob", 2, 2002);
    let alice_address = alice.address().clone();
    let bob_address = bob.address().clone();

    let bundle = bob
        .generate_pre_key_bundle(now(), 1, 2, 3)
        .expect("pre key bundle");

    // Initiating twice with the same bundle before any message is exchanged
    // must leave a usable session, not corrupt it.
    alice
        .initiate_session(&bob_address, &bundle, now())
        .expect("first initiate");
    alice
        .initiate_session(&bob_address, &bundle, now())
        .expect("second initiate");

    let first = alice
        .seal(&bob_address, b"after duplicate initiate", now())
        .expect("seal after duplicate initiate");
    assert_eq!(first.kind(), SignalMessageKind::PreKey);
    assert_eq!(
        bob.open(&alice_address, &first)
            .expect("open after duplicate initiate"),
        b"after duplicate initiate"
    );
    let reply = bob
        .seal(&alice_address, b"bob after duplicate initiate", now())
        .expect("bob reply");
    assert_eq!(
        alice.open(&bob_address, &reply).expect("alice open reply"),
        b"bob after duplicate initiate"
    );

    // Re-initiating mid-conversation with a fresh bundle must not break the
    // existing conversation either.
    let fresh = bob
        .generate_pre_key_bundle(now(), 11, 12, 13)
        .expect("fresh pre key bundle");
    alice
        .initiate_session(&bob_address, &fresh, now())
        .expect("re-initiate");
    let after = alice
        .seal(&bob_address, b"after re-initiate", now())
        .expect("seal after re-initiate");
    assert_eq!(after.kind(), SignalMessageKind::PreKey);
    assert_eq!(
        bob.open(&alice_address, &after)
            .expect("open after re-initiate"),
        b"after re-initiate"
    );
    let reply_after = bob
        .seal(&alice_address, b"reply after re-initiate", now())
        .expect("reply after re-initiate");
    assert_eq!(
        alice
            .open(&bob_address, &reply_after)
            .expect("open reply after re-initiate"),
        b"reply after re-initiate"
    );
}

#[test]
fn tampered_bundle_is_rejected() {
    let mut alice = device("alice", 1, 1001);
    let mut bob = device("bob", 1, 2002);
    let bob_address = bob.address().clone();
    let bundle = bob
        .generate_pre_key_bundle(now(), 1, 2, 3)
        .expect("pre key bundle");

    // Tampered signed pre-key signature.
    let mut bad_signature = bundle.clone();
    bad_signature.signed_pre_key_signature[0] ^= 0x01;
    assert_eq!(
        alice.initiate_session(&bob_address, &bad_signature, now()),
        Err(SignalError::SignatureInvalid)
    );

    // Tampered Kyber pre-key signature.
    let mut bad_kyber = bundle.clone();
    bad_kyber.kyber_pre_key_signature[0] ^= 0x01;
    assert_eq!(
        alice.initiate_session(&bob_address, &bad_kyber, now()),
        Err(SignalError::SignatureInvalid)
    );

    // A different (valid) identity key does not match the signatures.
    let eve = device("eve", 1, 3003);
    let mut wrong_identity = bundle.clone();
    wrong_identity.identity_key = eve.identity_public_key().expect("eve identity");
    assert_eq!(
        alice.initiate_session(&bob_address, &wrong_identity, now()),
        Err(SignalError::SignatureInvalid)
    );

    // No session was created by any rejected bundle.
    assert!(matches!(
        alice.seal(&bob_address, b"x", now()),
        Err(SignalError::SessionNotFound)
    ));
}

#[test]
fn malformed_bundle_is_rejected() {
    let mut alice = device("alice", 1, 1001);
    let mut bob = device("bob", 1, 2002);
    let bob_address = bob.address().clone();
    let bundle: ExportedPreKeyBundle = bob
        .generate_pre_key_bundle(now(), 1, 2, 3)
        .expect("pre key bundle");

    let mut bad_identity = bundle.clone();
    bad_identity.identity_key.clear();
    assert_eq!(
        alice.initiate_session(&bob_address, &bad_identity, now()),
        Err(SignalError::InvalidPreKeyBundle)
    );

    let mut bad_pre_key = bundle.clone();
    bad_pre_key.pre_key_public.truncate(3);
    assert_eq!(
        alice.initiate_session(&bob_address, &bad_pre_key, now()),
        Err(SignalError::InvalidPreKeyBundle)
    );

    let mut bad_kyber = bundle.clone();
    bad_kyber.kyber_pre_key_public.clear();
    assert_eq!(
        alice.initiate_session(&bob_address, &bad_kyber, now()),
        Err(SignalError::InvalidPreKeyBundle)
    );
}

#[test]
fn tampered_ciphertext_fails_without_plaintext() {
    let mut alice = device("alice", 1, 1001);
    let mut bob = device("bob", 1, 2002);
    let alice_address = alice.address().clone();
    let bob_address = bob.address().clone();

    let bundle = bob
        .generate_pre_key_bundle(now(), 1, 2, 3)
        .expect("pre key bundle");
    alice
        .initiate_session(&bob_address, &bundle, now())
        .expect("initiate");

    let marker = b"sensitive-plaintext-marker";
    let sealed = alice.seal(&bob_address, marker, now()).expect("alice seal");
    let tampered =
        SealedSignalMessage::from_parts(sealed.kind(), tamper_last_byte(sealed.bytes().to_vec()));
    let err = bob
        .open(&alice_address, &tampered)
        .expect_err("tampered prekey must fail");
    assert_eq!(err, SignalError::DecryptionFailed);
    let rendered = format!("{err}");
    assert!(!rendered.contains("sensitive-plaintext-marker"));

    // A failure must not consume the usable message: the untampered one opens.
    assert_eq!(
        bob.open(&alice_address, &sealed)
            .expect("untampered prekey"),
        marker
    );

    // Tampered Whisper (MAC) message fails as well and returns no plaintext.
    let reply_marker = b"reply-plaintext-marker";
    let reply = bob
        .seal(&alice_address, reply_marker, now())
        .expect("bob seal");
    let tampered_reply =
        SealedSignalMessage::from_parts(reply.kind(), tamper_last_byte(reply.bytes().to_vec()));
    let err = alice
        .open(&bob_address, &tampered_reply)
        .expect_err("tampered whisper must fail");
    assert_eq!(err, SignalError::DecryptionFailed);
    assert!(!format!("{err}").contains("reply-plaintext-marker"));
    assert_eq!(
        alice.open(&bob_address, &reply).expect("untampered reply"),
        reply_marker
    );

    // Truncated wire bytes are rejected at parse time.
    let truncated = SealedSignalMessage::from_parts(SignalMessageKind::Whisper, vec![0x33]);
    assert!(matches!(
        alice.open(&bob_address, &truncated),
        Err(SignalError::InvalidMessage) | Err(SignalError::DecryptionFailed)
    ));
}

#[test]
fn bundle_device_id_must_match_remote_address() {
    let mut alice = device("alice", 1, 1001);
    let mut bob = device("bob", 2, 2002);
    let alice_address = alice.address().clone();
    let bob_address = bob.address().clone();

    let bundle = bob
        .generate_pre_key_bundle(now(), 1, 2, 3)
        .expect("pre key bundle");
    assert_eq!(bundle.device_id, 2);

    // A bundle for device 2 is refused when addressed to device 1.
    assert_eq!(
        alice.initiate_session(&alice_address, &bundle, now()),
        Err(SignalError::InvalidPreKeyBundle)
    );
    assert!(matches!(
        alice.seal(&alice_address, b"x", now()),
        Err(SignalError::SessionNotFound)
    ));

    // The same bundle is accepted for its matching address.
    alice
        .initiate_session(&bob_address, &bundle, now())
        .expect("matching device id");
    let sealed = alice
        .seal(&bob_address, b"matching device id", now())
        .expect("alice seal");
    assert_eq!(
        bob.open(&alice_address, &sealed).expect("bob open"),
        b"matching device id"
    );
}

#[test]
fn identity_key_pair_serialization_round_trip() {
    let original = device("alice", 1, 1001);
    let bytes = original
        .serialize_identity_key_pair()
        .expect("serialize identity");
    let restored =
        SignalDevice::from_identity_serialized("alice", 1, 1001, &bytes).expect("restore identity");
    assert_eq!(
        original.identity_public_key().expect("original identity"),
        restored.identity_public_key().expect("restored identity")
    );

    assert_eq!(
        SignalDevice::from_identity_serialized("alice", 1, 1001, &[0, 1, 2]).err(),
        Some(SignalError::InvalidIdentityKey)
    );
    assert_eq!(
        SignalDevice::new("alice", 0, 1001).err(),
        Some(SignalError::InvalidDeviceId)
    );
    assert_eq!(
        SignalDevice::new("alice", 128, 1001).err(),
        Some(SignalError::InvalidDeviceId)
    );
}


#[test]
fn session_existence_is_reported_without_consuming_ratchet_state() {
    let mut alice = device("alice", 1, 1001);
    let mut bob = device("bob", 1, 2002);
    let alice_address = alice.address().clone();
    let bob_address = bob.address().clone();

    // Nothing exists before an initiation.
    assert_eq!(alice.has_session(&bob_address), Ok(false));
    assert_eq!(bob.has_session(&alice_address), Ok(false));

    let bundle = bob
        .generate_pre_key_bundle(now(), 1, 2, 3)
        .expect("pre key bundle");
    alice
        .initiate_session(&bob_address, &bundle, now())
        .expect("initiate");

    // The initiator holds a session; the responder does not until it decrypts.
    assert_eq!(alice.has_session(&bob_address), Ok(true));
    assert_eq!(bob.has_session(&alice_address), Ok(false));

    let first = alice.seal(&bob_address, b"first", now()).expect("alice seal");
    assert_eq!(bob.open(&alice_address, &first).expect("bob open"), b"first");
    assert_eq!(bob.has_session(&alice_address), Ok(true));

    // Asking must not advance the ratchet: the next message still decrypts.
    assert_eq!(alice.has_session(&bob_address), Ok(true));
    let second = alice
        .seal(&bob_address, b"second", now())
        .expect("alice seal 2");
    assert_eq!(bob.open(&alice_address, &second).expect("bob open 2"), b"second");
}
