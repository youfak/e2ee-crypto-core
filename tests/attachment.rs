//! Behaviour tests for the attachment container (AGENTS.md section 16).
//!
//! The negative cases matter more than the round trip: a container that
//! silently accepts a truncated, reordered or re-chunked attachment would
//! break the guarantee that the object storage only ever holds ciphertext the
//! recipient can verify.

use e2ee_crypto_core::attachment::{
    self, plaintext_len, sealed_len, Decryptor, Encryptor, ATTACHMENT_HEADER_LEN,
    ATTACHMENT_KEY_LEN, ATTACHMENT_MAX_CHUNK_SIZE, ATTACHMENT_MIN_CHUNK_SIZE, ATTACHMENT_TAG_LEN,
};
use e2ee_crypto_core::error::{
    E2EE_ERR_AEAD_FAILURE, E2EE_ERR_INVALID_CHUNK_SIZE, E2EE_ERR_INVALID_FORMAT,
};

const CHUNK: usize = 64;
const AAD: &[u8] = b"conversation=s1;sender=u1;attachment=a1";

fn key() -> [u8; ATTACHMENT_KEY_LEN] {
    attachment::generate_key().expect("key")
}

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

#[test]
fn roundtrip_at_every_chunk_boundary() {
    let k = key();
    for len in [
        0usize,
        1,
        CHUNK - 1,
        CHUNK,
        CHUNK + 1,
        2 * CHUNK,
        3 * CHUNK + 7,
        1000,
    ] {
        let plaintext = pattern(len);
        let sealed = attachment::seal(&k, AAD, &plaintext, CHUNK).expect("seal");
        assert_eq!(sealed.len(), sealed_len(len, CHUNK).expect("sealed_len"));
        assert_eq!(plaintext_len(&sealed), Some(len));
        let opened = attachment::open(&k, AAD, &sealed).expect("open");
        assert_eq!(opened, plaintext, "length {len}");
    }
}

#[test]
fn framing_holds_plaintext_len_over_chunk_size_plus_one_chunks() {
    let k = key();
    for (len, chunks) in [
        (0usize, 1usize),
        (1, 1),
        (CHUNK, 2),
        (CHUNK + 1, 2),
        (2 * CHUNK, 3),
    ] {
        let sealed = attachment::seal(&k, AAD, &pattern(len), CHUNK).expect("seal");
        let expected = ATTACHMENT_HEADER_LEN + len + chunks * ATTACHMENT_TAG_LEN;
        assert_eq!(sealed.len(), expected, "length {len}");
    }
}

#[test]
fn empty_plaintext_still_has_a_final_chunk() {
    let k = key();
    let sealed = attachment::seal(&k, AAD, b"", CHUNK).expect("seal");
    assert_eq!(sealed.len(), ATTACHMENT_HEADER_LEN + ATTACHMENT_TAG_LEN);
    assert_eq!(attachment::open(&k, AAD, &sealed).expect("open"), b"");
}

#[test]
fn streaming_matches_the_whole_buffer_api() {
    let k = key();
    let plaintext = pattern(5 * CHUNK + 13);
    let whole = attachment::seal(&k, AAD, &plaintext, CHUNK).expect("seal");

    // Feed the streaming encryptor in uneven pieces.
    let mut encryptor = Encryptor::new(&k, AAD, CHUNK).expect("encryptor");
    let mut streamed = Vec::new();
    for piece in plaintext.chunks(7) {
        encryptor.update(piece, &mut streamed).expect("update");
    }
    encryptor.finish(&mut streamed).expect("finish");
    assert_eq!(streamed.len(), whole.len());

    // The prefix is random, so the two containers differ, but both decrypt.
    assert_eq!(
        attachment::open(&k, AAD, &streamed).expect("open streamed"),
        plaintext
    );

    // Streaming decryption, one byte at a time, must reach the same plaintext.
    let mut decryptor =
        Decryptor::new(&k, AAD, &whole[..ATTACHMENT_HEADER_LEN]).expect("decryptor");
    let mut out = Vec::new();
    for byte in &whole[ATTACHMENT_HEADER_LEN..] {
        decryptor.update(&[*byte], &mut out).expect("update");
    }
    decryptor.finish(&mut out).expect("finish");
    assert_eq!(out, plaintext);
}

#[test]
fn truncated_containers_are_rejected() {
    let k = key();
    let plaintext = pattern(3 * CHUNK + 5);
    let sealed = attachment::seal(&k, AAD, &plaintext, CHUNK).expect("seal");

    for cut in [1usize, ATTACHMENT_TAG_LEN, CHUNK + ATTACHMENT_TAG_LEN] {
        let mut bad = sealed.clone();
        bad.truncate(bad.len() - cut);
        assert!(
            attachment::open(&k, AAD, &bad).is_err(),
            "truncating {cut} bytes must fail"
        );
    }

    // Drop a middle chunk: the framing shifts and the counters no longer match.
    let chunk_cipher_len = CHUNK + ATTACHMENT_TAG_LEN;
    let mut bad = Vec::new();
    bad.extend_from_slice(&sealed[..ATTACHMENT_HEADER_LEN + chunk_cipher_len]);
    bad.extend_from_slice(&sealed[ATTACHMENT_HEADER_LEN + 2 * chunk_cipher_len..]);
    assert!(attachment::open(&k, AAD, &bad).is_err());
}

#[test]
fn reordered_and_duplicated_chunks_are_rejected() {
    let k = key();
    let plaintext = pattern(3 * CHUNK);
    let sealed = attachment::seal(&k, AAD, &plaintext, CHUNK).expect("seal");
    let chunk_cipher_len = CHUNK + ATTACHMENT_TAG_LEN;
    let body = &sealed[ATTACHMENT_HEADER_LEN..];
    assert_eq!(body.len(), 3 * chunk_cipher_len + ATTACHMENT_TAG_LEN);

    // Swap the first two full chunks.
    let mut swapped = sealed[..ATTACHMENT_HEADER_LEN].to_vec();
    swapped.extend_from_slice(&body[chunk_cipher_len..2 * chunk_cipher_len]);
    swapped.extend_from_slice(&body[..chunk_cipher_len]);
    swapped.extend_from_slice(&body[2 * chunk_cipher_len..]);
    assert!(attachment::open(&k, AAD, &swapped).is_err());

    // Duplicate the first chunk and drop the second.
    let mut duplicated = sealed[..ATTACHMENT_HEADER_LEN].to_vec();
    duplicated.extend_from_slice(&body[..chunk_cipher_len]);
    duplicated.extend_from_slice(&body[..chunk_cipher_len]);
    duplicated.extend_from_slice(&body[2 * chunk_cipher_len..]);
    assert!(attachment::open(&k, AAD, &duplicated).is_err());
}

#[test]
fn tampered_header_and_body_are_rejected() {
    let k = key();
    let plaintext = pattern(2 * CHUNK + 3);
    let sealed = attachment::seal(&k, AAD, &plaintext, CHUNK).expect("seal");

    // Every header byte is authenticated: flipping any of them must fail.
    for index in 0..ATTACHMENT_HEADER_LEN {
        let mut bad = sealed.clone();
        bad[index] ^= 0x01;
        assert!(
            attachment::open(&k, AAD, &bad).is_err(),
            "header byte {index} must be authenticated"
        );
    }

    // A flipped body byte must fail as well.
    for index in [ATTACHMENT_HEADER_LEN, sealed.len() - 1] {
        let mut bad = sealed.clone();
        bad[index] ^= 0x80;
        assert!(
            attachment::open(&k, AAD, &bad).is_err(),
            "body byte {index} must be authenticated"
        );
    }
}

#[test]
fn wrong_key_and_wrong_associated_data_are_rejected() {
    let k = key();
    let other = key();
    let sealed = attachment::seal(&k, AAD, b"attachment body", CHUNK).expect("seal");

    let err = attachment::open(&other, AAD, &sealed).expect_err("wrong key");
    assert_eq!(err.code(), E2EE_ERR_AEAD_FAILURE);

    let err = attachment::open(&k, b"conversation=s2", &sealed).expect_err("wrong aad");
    assert_eq!(err.code(), E2EE_ERR_AEAD_FAILURE);

    let err = attachment::open(&k, b"", &sealed).expect_err("missing aad");
    assert_eq!(err.code(), E2EE_ERR_AEAD_FAILURE);
}

#[test]
fn containers_are_unique_per_attachment() {
    let k = key();
    let first = attachment::seal(&k, AAD, b"same plaintext", CHUNK).expect("seal");
    let second = attachment::seal(&k, AAD, b"same plaintext", CHUNK).expect("seal");
    assert_ne!(
        first, second,
        "a fresh nonce prefix must change the container"
    );
    assert_ne!(first[9..16], second[9..16], "nonce prefix must differ");
}

#[test]
fn chunk_size_is_validated_on_both_sides() {
    let k = key();
    assert_eq!(
        attachment::seal(&k, AAD, b"x", 0).expect_err("zero").code(),
        E2EE_ERR_INVALID_CHUNK_SIZE
    );
    assert_eq!(
        attachment::seal(&k, AAD, b"x", ATTACHMENT_MAX_CHUNK_SIZE + 1)
            .expect_err("too large")
            .code(),
        E2EE_ERR_INVALID_CHUNK_SIZE
    );
    assert!(attachment::seal(&k, AAD, b"x", ATTACHMENT_MIN_CHUNK_SIZE).is_ok());

    // A received header with an out-of-range chunk size is a format error, not
    // a hint about which field was wrong.
    let mut sealed = attachment::seal(&k, AAD, b"x", CHUNK).expect("seal");
    sealed[5..9].copy_from_slice(&0u32.to_be_bytes());
    assert_eq!(
        attachment::open(&k, AAD, &sealed)
            .expect_err("bad chunk size")
            .code(),
        E2EE_ERR_INVALID_FORMAT
    );
}

#[test]
fn malformed_headers_are_rejected() {
    let k = key();
    let sealed = attachment::seal(&k, AAD, b"body", CHUNK).expect("seal");

    assert_eq!(
        attachment::open(&k, AAD, &sealed[..ATTACHMENT_HEADER_LEN - 1])
            .expect_err("short")
            .code(),
        E2EE_ERR_INVALID_FORMAT
    );

    let mut bad_magic = sealed.clone();
    bad_magic[0] = b'X';
    assert_eq!(
        attachment::open(&k, AAD, &bad_magic)
            .expect_err("magic")
            .code(),
        E2EE_ERR_INVALID_FORMAT
    );

    let mut bad_version = sealed.clone();
    bad_version[4] = 2;
    assert_eq!(
        attachment::open(&k, AAD, &bad_version)
            .expect_err("version")
            .code(),
        E2EE_ERR_INVALID_FORMAT
    );

    // A header with no chunk at all cannot be closed.
    assert_eq!(
        attachment::open(&k, AAD, &sealed[..ATTACHMENT_HEADER_LEN])
            .expect_err("no chunk")
            .code(),
        E2EE_ERR_INVALID_FORMAT
    );
}

#[test]
fn many_chunks_keep_the_counter_honest() {
    let k = key();
    let plaintext = pattern(1000 * CHUNK + 1);
    let sealed = attachment::seal(&k, AAD, &plaintext, CHUNK).expect("seal");
    assert_eq!(plaintext_len(&sealed), Some(plaintext.len()));
    assert_eq!(attachment::open(&k, AAD, &sealed).expect("open"), plaintext);
}

#[test]
fn sealed_len_and_plaintext_len_agree_with_the_container() {
    let k = key();
    for len in [0usize, 1, CHUNK, 10 * CHUNK + 1] {
        let sealed = attachment::seal(&k, AAD, &pattern(len), CHUNK).expect("seal");
        assert_eq!(sealed_len(len, CHUNK), Some(sealed.len()));
        assert_eq!(plaintext_len(&sealed), Some(len));
    }
    assert_eq!(sealed_len(10, 0), None);
    assert_eq!(sealed_len(10, ATTACHMENT_MAX_CHUNK_SIZE + 1), None);
}
