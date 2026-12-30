//! Pinned attachment containers (AGENTS.md section 16).
//!
//! These vectors pin the container format of format version 1. A container
//! carries a random nonce prefix, so the vectors were produced once with
//! `cargo run --example attachment_vector` and are pasted here; the key, the
//! associated data, the chunk size and the plaintext are fixed.
//!
//! The point of the file is stability: if a change to `src/attachment.rs` makes
//! a container written by an earlier build fail to open, these tests fail, and
//! that is a format break rather than a refactor.

use e2ee_crypto_core::attachment::{
    self, parse_header, plaintext_len, ATTACHMENT_FORMAT_VERSION, ATTACHMENT_HEADER_LEN,
    ATTACHMENT_KEY_LEN, ATTACHMENT_MAGIC, ATTACHMENT_NONCE_PREFIX_LEN,
};
use e2ee_crypto_core::error::E2EE_ERR_INVALID_FORMAT;

/// Fixed key: 0x00..=0x1f. A public test constant, never a real key.
const KEY: [u8; ATTACHMENT_KEY_LEN] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
];

/// Fixed associated data: the conversation, sender and attachment binding.
const AAD: &[u8] = b"openim.attachment.v1|conversation=s1|sender=u1|attachment=a1";

/// Chunk size of both pinned vectors.
const CHUNK: usize = 64;

/// 150 byte plaintext, three chunks (64 + 64 + 22), 214 byte container.
const BODY_CONTAINER: &str = "4532415401000000407663bc16420a387ab75bd29a2990346adf810298c4b7df4201a505802134000f6576714db395251f850c6ba9b74834ee03386cdd3f72b5ecb9d4d0b3203b3cc8fbd61ed9e0a0a6bf2f184edb744ba1831d22212b4f965e6d79ae4a82e404aa6f87faac9c3b918fcb01a94ef1a779c90f345a614005e0941fc97273388f32e91b7e20b1d0b78ee0bbdeb64f5cff9344186b44627f2be112ca621ac15745672ed915dcd9dfbf83ed424953a74d508ab227d97ce7f40e78c8e6e6ca3581af826deaf1aab743f4efac3b4041e96d2b";
const BODY_PLAINTEXT: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495";

/// Empty plaintext, one empty final chunk, 32 byte container.
const EMPTY_CONTAINER: &str = "4532415401000000401e49b13724c21e4b3fc3e8114f91ab3bc7eac6f428412a";

fn unhex(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    assert_eq!(bytes.len() % 2, 0, "odd hex length");
    bytes
        .chunks(2)
        .map(|pair| {
            let hi = (pair[0] as char).to_digit(16).expect("hex") as u8;
            let lo = (pair[1] as char).to_digit(16).expect("hex") as u8;
            (hi << 4) | lo
        })
        .collect()
}

#[test]
fn pinned_body_container_opens_to_the_pinned_plaintext() {
    let container = unhex(BODY_CONTAINER);
    let expected = unhex(BODY_PLAINTEXT);
    assert_eq!(container.len(), 214);
    assert_eq!(expected.len(), 150);
    assert_eq!(plaintext_len(&container), Some(150));
    let opened = attachment::open(&KEY, AAD, &container).expect("open");
    assert_eq!(opened, expected);
}

#[test]
fn pinned_empty_container_opens_to_an_empty_plaintext() {
    let container = unhex(EMPTY_CONTAINER);
    assert_eq!(container.len(), 32);
    assert_eq!(plaintext_len(&container), Some(0));
    let opened = attachment::open(&KEY, AAD, &container).expect("open");
    assert!(opened.is_empty());
}

#[test]
fn pinned_headers_carry_the_documented_fields() {
    for (hex, prefix) in [
        (BODY_CONTAINER, [0x76u8, 0x63, 0xbc, 0x16, 0x42, 0x0a, 0x38]),
        (
            EMPTY_CONTAINER,
            [0x1eu8, 0x49, 0xb1, 0x37, 0x24, 0xc2, 0x1e],
        ),
    ] {
        let container = unhex(hex);
        assert_eq!(&container[..4], &ATTACHMENT_MAGIC[..]);
        assert_eq!(container[4], ATTACHMENT_FORMAT_VERSION);
        let header = parse_header(&container).expect("header");
        assert_eq!(header.chunk_size, CHUNK);
        assert_eq!(header.prefix, prefix);
        assert_eq!(header.prefix.len(), ATTACHMENT_NONCE_PREFIX_LEN);
    }
}

#[test]
fn pinned_containers_reject_a_wrong_key_and_wrong_associated_data() {
    let container = unhex(BODY_CONTAINER);
    let mut other_key = KEY;
    other_key[0] ^= 0x01;
    assert!(attachment::open(&other_key, AAD, &container).is_err());
    assert!(attachment::open(&KEY, b"openim.attachment.v1", &container).is_err());
    assert!(attachment::open(&KEY, b"", &container).is_err());
}

#[test]
fn pinned_containers_reject_truncation() {
    let container = unhex(BODY_CONTAINER);
    for cut in [1usize, 16, 80] {
        let mut bad = container.clone();
        bad.truncate(bad.len() - cut);
        assert!(
            attachment::open(&KEY, AAD, &bad).is_err(),
            "truncating {cut} bytes must fail"
        );
    }
    // The header alone is not a container.
    assert_eq!(
        attachment::open(&KEY, AAD, &container[..ATTACHMENT_HEADER_LEN])
            .expect_err("header only")
            .code(),
        E2EE_ERR_INVALID_FORMAT
    );
}

#[test]
fn sealing_the_same_input_again_produces_a_different_container() {
    // The vector pins the format and the decryption path, not a deterministic
    // seal: the nonce prefix is fresh per attachment by design.
    let plaintext = unhex(BODY_PLAINTEXT);
    let resealed = attachment::seal(&KEY, AAD, &plaintext, CHUNK).expect("seal");
    let pinned = unhex(BODY_CONTAINER);
    assert_ne!(resealed, pinned);
    assert_ne!(resealed[9..16], pinned[9..16]);
    assert_eq!(resealed.len(), pinned.len());
    assert_eq!(
        attachment::open(&KEY, AAD, &resealed).expect("open"),
        plaintext
    );
}
