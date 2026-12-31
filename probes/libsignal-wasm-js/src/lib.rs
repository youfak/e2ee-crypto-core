//! libsignal on wasm32-unknown-unknown with the Web Crypto randomness source.
//!
//! This probe is the DEC-32 path: randomness comes from getrandom's `wasm_js`
//! backend, which calls `globalThis.crypto.getRandomValues` through
//! wasm-bindgen. There is no host import and no `custom` backend hook: the
//! module must not define `__getrandom_v03_custom`, and the generated wasm must
//! not import any `e2ee_host` module. The verification scripts assert both.
//!
//! libsignal is pinned to the same full commit as ../libsignal-wasm.
//!
//! The exported `probe_libsignal_roundtrip` exercises real libsignal-protocol
//! code: identity/key generation, PQXDH pre-key bundle, session initiation, and
//! bidirectional message encryption/decryption with the in-memory protocol
//! store. It returns 0 on success or a non-zero step code on failure. The wall
//! clock is supplied as a fixed SystemTime instead of calling
//! SystemTime::now(), which is not available on wasm32-unknown-unknown.

use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, SystemTime};

use libsignal_protocol::*;
use rand::rngs::OsRng;
use rand::TryRngCore as _;
use wasm_bindgen::prelude::*;

/// Minimal executor: protocol futures used here do no I/O and are ready on the
/// first poll; no async runtime is required.
fn block_on<F: Future>(fut: F) -> F::Output {
	let mut fut = pin!(fut);
	loop {
		match fut.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
			Poll::Ready(v) => return v,
			Poll::Pending => core::hint::spin_loop(),
		}
	}
}

macro_rules! step {
	($code:expr, $expr:expr) => {
		match $expr {
			Ok(v) => v,
			Err(_) => return $code,
		}
	};
}

async fn run() -> u32 {
	const NOW_MILLIS: u64 = 1_700_000_000_000;
	let now = SystemTime::UNIX_EPOCH + Duration::from_millis(NOW_MILLIS);

	let mut rng = OsRng.unwrap_err();

	// --- Bob ---
	let bob_identity = IdentityKeyPair::generate(&mut rng);
	let mut bob_store = step!(10, InMemSignalProtocolStore::new(bob_identity, 1234));
	let bob_address = ProtocolAddress::new("bob".to_owned(), step!(11, DeviceId::new(1)));

	let pre_key_pair = KeyPair::generate(&mut rng);
	let signed_pre_key_pair = KeyPair::generate(&mut rng);
	let kyber_pre_key_pair = kem::KeyPair::generate(kem::KeyType::Kyber1024, &mut rng);

	let signed_pre_key_public = signed_pre_key_pair.public_key.serialize();
	let bob_identity_key_pair = step!(12, bob_store.get_identity_key_pair().await);
	let signed_pre_key_signature = step!(
		12,
		bob_identity_key_pair
			.private_key()
			.calculate_signature(&signed_pre_key_public, &mut rng)
	);
	let kyber_pre_key_public = kyber_pre_key_pair.public_key.serialize();
	let kyber_pre_key_signature = step!(
		13,
		bob_identity_key_pair
			.private_key()
			.calculate_signature(&kyber_pre_key_public, &mut rng)
	);

	let pre_key_id: PreKeyId = 1.into();
	let signed_pre_key_id: SignedPreKeyId = 2.into();
	let kyber_pre_key_id: KyberPreKeyId = 3.into();

	let bundle = step!(
		14,
		PreKeyBundle::new(
			1234,
			step!(14, DeviceId::new(1)),
			Some((pre_key_id, pre_key_pair.public_key)),
			signed_pre_key_id,
			signed_pre_key_pair.public_key,
			signed_pre_key_signature.to_vec(),
			kyber_pre_key_id,
			kyber_pre_key_pair.public_key.clone(),
			kyber_pre_key_signature.to_vec(),
			*bob_identity_key_pair.identity_key(),
		)
	);

	step!(15, bob_store.save_pre_key(pre_key_id, &PreKeyRecord::new(pre_key_id, &pre_key_pair)).await);
	step!(
		16,
		bob_store
			.save_signed_pre_key(
				signed_pre_key_id,
				&SignedPreKeyRecord::new(
					signed_pre_key_id,
					Timestamp::from_epoch_millis(NOW_MILLIS),
					&signed_pre_key_pair,
					&signed_pre_key_signature,
				),
			)
			.await
	);
	step!(
		17,
		bob_store
			.save_kyber_pre_key(
				kyber_pre_key_id,
				&KyberPreKeyRecord::new(
					kyber_pre_key_id,
					Timestamp::from_epoch_millis(NOW_MILLIS),
					&kyber_pre_key_pair,
					&kyber_pre_key_signature,
				),
			)
			.await
	);

	// --- Alice ---
	let alice_identity = IdentityKeyPair::generate(&mut rng);
	let mut alice_store = step!(20, InMemSignalProtocolStore::new(alice_identity, 5678));
	let alice_address = ProtocolAddress::new("alice".to_owned(), step!(21, DeviceId::new(1)));

	step!(
		22,
		initiate_session(
			&bob_address,
			&alice_address,
			&mut alice_store.session_store,
			&mut alice_store.identity_store,
			&bundle,
			now,
			&mut rng,
		)
		.await
	);

	let pt = b"hello from wasm libsignal";
	let ct = step!(
		23,
		message_encrypt(
			pt,
			&bob_address,
			&alice_address,
			&mut alice_store.session_store,
			&mut alice_store.identity_store,
			now,
			&mut rng,
		)
		.await
	);
	let bob_pt = step!(
		24,
		message_decrypt(
			&ct,
			&alice_address,
			&bob_address,
			&mut bob_store.session_store,
			&mut bob_store.identity_store,
			&mut bob_store.pre_key_store,
			&mut bob_store.signed_pre_key_store,
			&mut bob_store.kyber_pre_key_store,
			&mut rng,
		)
		.await
	);
	if bob_pt != pt {
		return 25;
	}

	let reply = b"reply from wasm libsignal";
	let reply_ct = step!(
		26,
		message_encrypt(
			reply,
			&alice_address,
			&bob_address,
			&mut bob_store.session_store,
			&mut bob_store.identity_store,
			now,
			&mut rng,
		)
		.await
	);
	let alice_pt = step!(
		27,
		message_decrypt(
			&reply_ct,
			&bob_address,
			&alice_address,
			&mut alice_store.session_store,
			&mut alice_store.identity_store,
			&mut alice_store.pre_key_store,
			&mut alice_store.signed_pre_key_store,
			&mut alice_store.kyber_pre_key_store,
			&mut rng,
		)
		.await
	);
	if alice_pt != reply {
		return 28;
	}

	0
}

/// Runs a full libsignal PQXDH session + bidirectional encrypt/decrypt.
/// Returns 0 on success, or a non-zero step code on failure.
#[wasm_bindgen]
pub fn probe_libsignal_roundtrip() -> u32 {
	block_on(run())
}
