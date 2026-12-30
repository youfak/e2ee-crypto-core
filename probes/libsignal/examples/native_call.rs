//! Minimal native runtime call against the pinned libsignal-protocol rev.
//! Builds a pre-key bundle, establishes a PQXDH session, then encrypts and
//! decrypts a message in both directions using the in-memory stores.
//! Run: cargo run --release --example native_call

use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};
use std::time::SystemTime;

use libsignal_protocol::*;
use rand::rngs::OsRng;
use rand::TryRngCore as _;

/// Minimal executor: the protocol futures used here do no I/O, so polling
/// until Ready is enough; no async runtime is required.
fn block_on<F: Future>(fut: F) -> F::Output {
    let mut fut = pin!(fut);
    loop {
        match fut.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(v) => return v,
            Poll::Pending => std::thread::yield_now(),
        }
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut rng = OsRng.unwrap_err();
    let now = SystemTime::now();
    let now_millis = now
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    // --- Bob ---
    let bob_identity = IdentityKeyPair::generate(&mut rng);
    let mut bob_store = InMemSignalProtocolStore::new(bob_identity, 1234)?;
    let bob_address = ProtocolAddress::new("bob".to_owned(), DeviceId::new(1)?);

    let pre_key_pair = KeyPair::generate(&mut rng);
    let signed_pre_key_pair = KeyPair::generate(&mut rng);
    let kyber_pre_key_pair = kem::KeyPair::generate(kem::KeyType::Kyber1024, &mut rng);

    let signed_pre_key_public = signed_pre_key_pair.public_key.serialize();
    let signed_pre_key_signature = bob_store
        .get_identity_key_pair()
        .await?
        .private_key()
        .calculate_signature(&signed_pre_key_public, &mut rng)?;
    let kyber_pre_key_public = kyber_pre_key_pair.public_key.serialize();
    let kyber_pre_key_signature = bob_store
        .get_identity_key_pair()
        .await?
        .private_key()
        .calculate_signature(&kyber_pre_key_public, &mut rng)?;

    let pre_key_id: PreKeyId = 1.into();
    let signed_pre_key_id: SignedPreKeyId = 2.into();
    let kyber_pre_key_id: KyberPreKeyId = 3.into();

    let bundle = PreKeyBundle::new(
        1234,
        DeviceId::new(1)?,
        Some((pre_key_id, pre_key_pair.public_key)),
        signed_pre_key_id,
        signed_pre_key_pair.public_key,
        signed_pre_key_signature.to_vec(),
        kyber_pre_key_id,
        kyber_pre_key_pair.public_key.clone(),
        kyber_pre_key_signature.to_vec(),
        *bob_store.get_identity_key_pair().await?.identity_key(),
    )?;

    bob_store
        .save_pre_key(pre_key_id, &PreKeyRecord::new(pre_key_id, &pre_key_pair))
        .await?;
    bob_store
        .save_signed_pre_key(
            signed_pre_key_id,
            &SignedPreKeyRecord::new(
                signed_pre_key_id,
                Timestamp::from_epoch_millis(now_millis),
                &signed_pre_key_pair,
                &signed_pre_key_signature,
            ),
        )
        .await?;
    bob_store
        .save_kyber_pre_key(
            kyber_pre_key_id,
            &KyberPreKeyRecord::new(
                kyber_pre_key_id,
                Timestamp::from_epoch_millis(now_millis),
                &kyber_pre_key_pair,
                &kyber_pre_key_signature,
            ),
        )
        .await?;

    // --- Alice ---
    let alice_identity = IdentityKeyPair::generate(&mut rng);
    let mut alice_store = InMemSignalProtocolStore::new(alice_identity, 5678)?;
    let alice_address = ProtocolAddress::new("alice".to_owned(), DeviceId::new(1)?);

    initiate_session(
        &bob_address,
        &alice_address,
        &mut alice_store.session_store,
        &mut alice_store.identity_store,
        &bundle,
        now,
        &mut rng,
    )
    .await?;

    let pt = b"hello from native libsignal";
    let ct = message_encrypt(
        pt,
        &bob_address,
        &alice_address,
        &mut alice_store.session_store,
        &mut alice_store.identity_store,
        now,
        &mut rng,
    )
    .await?;
    let wire = ct.serialize().to_vec();
    println!(
        "alice->bob ct type={:?} bytes={}",
        ct.message_type(),
        wire.len()
    );

    let bob_pt = message_decrypt(
        &ct,
        &alice_address,
        &bob_address,
        &mut bob_store.session_store,
        &mut bob_store.identity_store,
        &mut bob_store.pre_key_store,
        &bob_store.signed_pre_key_store,
        &mut bob_store.kyber_pre_key_store,
        &mut rng,
    )
    .await?;
    assert_eq!(bob_pt, pt);
    println!("bob decrypted: {}", String::from_utf8_lossy(&bob_pt));

    // --- reply: Bob -> Alice ---
    let reply = b"reply from bob";
    let reply_ct = message_encrypt(
        reply,
        &alice_address,
        &bob_address,
        &mut bob_store.session_store,
        &mut bob_store.identity_store,
        now,
        &mut rng,
    )
    .await?;
    println!(
        "bob->alice ct type={:?} bytes={}",
        reply_ct.message_type(),
        reply_ct.serialize().len()
    );
    let alice_pt = message_decrypt(
        &reply_ct,
        &bob_address,
        &alice_address,
        &mut alice_store.session_store,
        &mut alice_store.identity_store,
        &mut alice_store.pre_key_store,
        &alice_store.signed_pre_key_store,
        &mut alice_store.kyber_pre_key_store,
        &mut rng,
    )
    .await?;
    assert_eq!(alice_pt, reply);
    println!("alice decrypted: {}", String::from_utf8_lossy(&alice_pt));

    println!(
        "alice identity key bytes={}, bob identity key bytes={}",
        alice_store.get_identity_key_pair().await?.serialize().len(),
        bob_store.get_identity_key_pair().await?.serialize().len()
    );
    println!("NATIVE_CALL_OK");
    Ok(())
}

fn main() {
    match block_on(run()) {
        Ok(()) => {}
        Err(e) => {
            eprintln!("native_call failed: {e}");
            std::process::exit(1);
        }
    }
}
