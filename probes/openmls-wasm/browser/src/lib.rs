//! Real OpenMLS 0.10.0 round-trip compiled to wasm32-unknown-unknown.
//!
//! This probe creates two identities (Alice and Bob), builds an MLS group with
//! the ciphersuite MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519, adds
//! Bob via KeyPackage + Welcome + Commit, sends an encrypted application
//! message both ways, and verifies the plaintext and that ciphertext differed
//! from plaintext. It exercises the secure random source through
//! openmls_basic_credential/openmls_rust_crypto -> getrandom 0.4.4 wasm_js
//! backend (browser crypto.getRandomValues via wasm-bindgen).
//!
//! Nothing here is a production API; it is a runtime feasibility probe.

use openmls::{
    credentials::{BasicCredential, CredentialWithKey},
    framing::{MlsMessageBodyIn, MlsMessageIn, ProcessedMessageContent},
    group::{GroupId, MlsGroup, MlsGroupJoinConfig, StagedWelcome},
    key_packages::KeyPackage as OpenMlsKeyPackage,
    prelude::SignatureScheme,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::{types::Ciphersuite, OpenMlsProvider};
use tls_codec::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;

static CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519;

fn make_identity(
    provider: &OpenMlsRustCrypto,
    name: &str,
) -> Result<(SignatureKeyPair, CredentialWithKey), JsError> {
    let credential = BasicCredential::new(name.as_bytes().to_vec());
    let keypair = SignatureKeyPair::new(SignatureScheme::ED25519)?;
    keypair.store(provider.storage())?;
    let credential_with_key = CredentialWithKey {
        credential: credential.into(),
        signature_key: keypair.public().into(),
    };
    Ok((keypair, credential_with_key))
}

fn decrypt_application_message(
    provider: &OpenMlsRustCrypto,
    group: &mut MlsGroup,
    serialized: &[u8],
) -> Result<Vec<u8>, JsError> {
    let msg_in = MlsMessageIn::tls_deserialize(&mut &serialized[..])?;
    let processed = match msg_in.extract() {
        MlsMessageBodyIn::PublicMessage(m) => group.process_message(provider, m)?,
        MlsMessageBodyIn::PrivateMessage(m) => group.process_message(provider, m)?,
        other => {
            return Err(JsError::new(&format!(
                "expected application message, got {other:?}"
            )))
        }
    };
    match processed.into_content() {
        ProcessedMessageContent::ApplicationMessage(app) => Ok(app.into_bytes()),
        other => Err(JsError::new(&format!(
            "expected ApplicationMessage, got {other:?}"
        ))),
    }
}

/// Runs the complete MLS round-trip. Returns a status string on success.
#[wasm_bindgen]
pub fn run_mls_roundtrip() -> Result<String, JsError> {
    let alice_provider = OpenMlsRustCrypto::default();
    let bob_provider = OpenMlsRustCrypto::default();

    let (alice_keypair, alice_credential) = make_identity(&alice_provider, "alice")?;
    let (bob_keypair, bob_credential) = make_identity(&bob_provider, "bob")?;

    // Bob publishes a KeyPackage.
    let bob_key_package = OpenMlsKeyPackage::builder()
        .build(
            CIPHERSUITE,
            &bob_provider,
            &bob_keypair,
            bob_credential.clone(),
        )?
        .key_package()
        .clone();

    // Alice creates a group and adds Bob.
    let mut alice_group = MlsGroup::builder()
        .ciphersuite(CIPHERSUITE)
        .with_group_id(GroupId::from_slice(b"openmls-browser-probe"))
        .build(&alice_provider, &alice_keypair, alice_credential.clone())?;

    let (_commit, welcome_out, _group_info) = alice_group.add_members(
        &alice_provider,
        &alice_keypair,
        core::slice::from_ref(&bob_key_package),
    )?;
    alice_group.merge_pending_commit(&alice_provider)?;

    let serialized_welcome = welcome_out.tls_serialize_detached()?;
    let welcome_msg = MlsMessageIn::tls_deserialize(&mut serialized_welcome.as_slice())?;
    let welcome = match welcome_msg.extract() {
        MlsMessageBodyIn::Welcome(w) => w,
        other => {
            return Err(JsError::new(&format!(
                "expected Welcome, got {other:?}"
            )))
        }
    };

    // Bob joins using the Welcome and the out-of-band ratchet tree.
    let staged = StagedWelcome::new_from_welcome(
        &bob_provider,
        &MlsGroupJoinConfig::default(),
        welcome,
        Some(alice_group.export_ratchet_tree().into()),
    )?;
    let mut bob_group = staged.into_group(&bob_provider)?;

    // Alice -> Bob.
    let plaintext = b"hello from openmls wasm32";
    let out = alice_group.create_message(&alice_provider, &alice_keypair, plaintext)?;
    let ciphertext = out.tls_serialize_detached()?;
    if ciphertext.windows(plaintext.len()).any(|w| w == plaintext) {
        return Err(JsError::new("ciphertext contains plaintext"));
    }
    let bob_plaintext = decrypt_application_message(&bob_provider, &mut bob_group, &ciphertext)?;
    if bob_plaintext != plaintext {
        return Err(JsError::new("Alice->Bob plaintext mismatch"));
    }

    // Bob -> Alice.
    let reply = b"reply from openmls wasm32";
    let reply_out = bob_group.create_message(&bob_provider, &bob_keypair, reply)?;
    let reply_ciphertext = reply_out.tls_serialize_detached()?;
    let alice_plaintext =
        decrypt_application_message(&alice_provider, &mut alice_group, &reply_ciphertext)?;
    if alice_plaintext != reply {
        return Err(JsError::new("Bob->Alice plaintext mismatch"));
    }

    // Both members must derive the same exported secret at the current epoch.
    let alice_export = alice_group.export_secret(
        alice_provider.crypto(),
        "openmls-browser-probe-export",
        b"context",
        32,
    )?;
    let bob_export = bob_group.export_secret(
        bob_provider.crypto(),
        "openmls-browser-probe-export",
        b"context",
        32,
    )?;
    if alice_export.as_slice() != bob_export.as_slice() {
        return Err(JsError::new("exported secrets differ"));
    }

    Ok(format!(
        "OPENMLS_WASM_OK welcome_bytes={} ciphertext_bytes={} reply_ciphertext_bytes={} export_hex={}",
        serialized_welcome.len(),
        ciphertext.len(),
        reply_ciphertext.len(),
        alice_export
            .as_slice()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    ))
}
