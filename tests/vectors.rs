//! Known-answer and behaviour tests for the AEAD.
//!
//! The RFC 8439 section 2.8.2 vector is checked byte for byte. It is the same
//! on every target, so running this file on `x86_64-pc-windows-gnu` and on
//! `wasm32-unknown-unknown` proves that both targets produce identical
//! ciphertext.

use e2ee_crypto_core::aead::{open, seal, AEAD_KEY_LEN, AEAD_NONCE_LEN, AEAD_TAG_LEN};

fn unhex(s: &str) -> Vec<u8> {
    let s: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    assert_eq!(s.len() % 2, 0, "odd number of hex digits");
    s.chunks(2)
        .map(|pair| {
            let hi = (pair[0] as char).to_digit(16).expect("hex") as u8;
            let lo = (pair[1] as char).to_digit(16).expect("hex") as u8;
            (hi << 4) | lo
        })
        .collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn rfc8439_known_answer() {
    let key = unhex(
        "808182838485868788898a8b8c8d8e8f
         909192939495969798999a9b9c9d9e9f",
    );
    let nonce = unhex("070000004041424344454647");
    let aad = unhex("50515253c0c1c2c3c4c5c6c7");
    let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let expected = unhex(
        "d31a8d34648e60db7b86afbc53ef7ec2
         a4aded51296e08fea9e2b5a736ee62d6
         3dbea45e8ca9671282fafb69da92728b
         1a71de0a9e060b2905d6a5b67ecd3b36
         92ddbd7f2d778b8c9803aee328091b58
         fab324e4fad675945585808b4831d7bc
         3ff4def08e4b7a9de576d26586cec64b
         6116
         1ae10b594f09e26a7e902ecbd0600691",
    );

    let key: [u8; AEAD_KEY_LEN] = key.try_into().expect("key length");
    let nonce: [u8; AEAD_NONCE_LEN] = nonce.try_into().expect("nonce length");

    let got = seal(&key, &nonce, &aad, plaintext).expect("seal");
    assert_eq!(
        hex(&got),
        hex(&expected),
        "ciphertext differs from RFC 8439"
    );
    assert_eq!(got.len(), plaintext.len() + AEAD_TAG_LEN);

    let back = open(&key, &nonce, &aad, &got).expect("open");
    assert_eq!(back, plaintext.to_vec());
}

#[test]
fn roundtrip_is_deterministic() {
    let key = [7u8; AEAD_KEY_LEN];
    let nonce = [9u8; AEAD_NONCE_LEN];
    let aad = b"conversation-id=sg_1;seq=42";
    let plaintext = b"hello e2ee";

    let first = seal(&key, &nonce, aad, plaintext).expect("seal");
    let second = seal(&key, &nonce, aad, plaintext).expect("seal");
    assert_eq!(
        first, second,
        "same inputs must produce the same ciphertext"
    );
    assert_eq!(
        open(&key, &nonce, aad, &first).expect("open"),
        plaintext.to_vec()
    );
}

#[test]
fn empty_plaintext_and_aad() {
    let key = [1u8; AEAD_KEY_LEN];
    let nonce = [2u8; AEAD_NONCE_LEN];

    let ct = seal(&key, &nonce, &[], &[]).expect("seal empty");
    assert_eq!(ct.len(), AEAD_TAG_LEN);
    assert!(open(&key, &nonce, &[], &ct).expect("open empty").is_empty());
}

#[test]
fn rejects_tampering() {
    let key = [3u8; AEAD_KEY_LEN];
    let nonce = [4u8; AEAD_NONCE_LEN];
    let aad = b"aad";
    let plaintext = b"payload that must not be readable after tampering";
    let mut ct = seal(&key, &nonce, aad, plaintext).expect("seal");

    for index in 0..ct.len() {
        let original = ct[index];
        ct[index] ^= 0x01;
        assert!(
            open(&key, &nonce, aad, &ct).is_err(),
            "flipping bit in byte {index} must be detected"
        );
        ct[index] = original;
    }
}

#[test]
fn rejects_wrong_key_nonce_and_aad() {
    let key = [5u8; AEAD_KEY_LEN];
    let nonce = [6u8; AEAD_NONCE_LEN];
    let aad = b"aad";
    let plaintext = b"payload";
    let ct = seal(&key, &nonce, aad, plaintext).expect("seal");

    let mut other_key = key;
    other_key[0] ^= 0xff;
    assert!(open(&other_key, &nonce, aad, &ct).is_err(), "wrong key");

    let mut other_nonce = nonce;
    other_nonce[0] ^= 0xff;
    assert!(open(&key, &other_nonce, aad, &ct).is_err(), "wrong nonce");

    assert!(open(&key, &nonce, b"other", &ct).is_err(), "wrong aad");
}

#[test]
fn rejects_truncated_ciphertext() {
    let key = [8u8; AEAD_KEY_LEN];
    let nonce = [9u8; AEAD_NONCE_LEN];
    let ct = seal(&key, &nonce, &[], b"payload").expect("seal");

    for len in 0..AEAD_TAG_LEN {
        assert!(
            open(&key, &nonce, &[], &ct[..len]).is_err(),
            "truncation to {len} bytes must be rejected"
        );
    }
}
