//! Cross-language attachment container vectors.
//!
//! `docs/protocol/attachment-container-vectors.json` holds containers produced
//! by this crate and containers produced by the Go cgo binding. Opening all of
//! them here proves that a container written on one side opens on the other,
//! and that the associated data of a Go-produced container is exactly the
//! AAD v1 encoding of its fields.

use std::fs;
use std::path::PathBuf;

use serde_json::Value as JsonValue;

use e2ee_crypto_core::attachment::{
    self, parse_header, plaintext_len, ATTACHMENT_FORMAT_VERSION, ATTACHMENT_HEADER_LEN,
    ATTACHMENT_KEY_LEN, ATTACHMENT_MAGIC,
};
use e2ee_crypto_core::attachment_aad::AttachmentAad;

struct Vector {
    name: String,
    produced_by: String,
    key: [u8; ATTACHMENT_KEY_LEN],
    aad: Vec<u8>,
    aad_fields: Option<JsonValue>,
    chunk_size: usize,
    plaintext: Vec<u8>,
    container: Vec<u8>,
}

fn vectors_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("docs")
        .join("protocol")
        .join("attachment-container-vectors.json")
}

fn unhex(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    assert_eq!(bytes.len() % 2, 0, "odd hex length");
    bytes
        .chunks(2)
        .map(|pair| {
            let hi = (pair[0] as char).to_digit(16).expect("hex digit") as u8;
            let lo = (pair[1] as char).to_digit(16).expect("hex digit") as u8;
            (hi << 4) | lo
        })
        .collect()
}

fn text_field(object: &JsonValue, key: &str) -> String {
    object
        .get(key)
        .and_then(JsonValue::as_str)
        .unwrap_or_else(|| panic!("missing string field `{key}`"))
        .to_string()
}

fn uint_field(object: &JsonValue, key: &str) -> u64 {
    object
        .get(key)
        .and_then(JsonValue::as_u64)
        .unwrap_or_else(|| panic!("missing unsigned field `{key}`"))
}

fn load_vectors() -> Vec<Vector> {
    let path = vectors_path();
    let raw = fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()));
    let root: JsonValue = serde_json::from_str(&raw).expect("vectors JSON must parse");

    assert_eq!(
        root.get("containerVersion").and_then(JsonValue::as_u64),
        Some(u64::from(ATTACHMENT_FORMAT_VERSION)),
        "containerVersion must match the container this build writes"
    );

    let entries = root
        .get("vectors")
        .and_then(JsonValue::as_array)
        .expect("vectors array");
    assert!(entries.len() >= 4, "expected at least four vectors");

    entries
        .iter()
        .map(|entry| {
            let key_bytes = unhex(&text_field(entry, "key"));
            let key: [u8; ATTACHMENT_KEY_LEN] = key_bytes
                .try_into()
                .expect("key must be exactly ATTACHMENT_KEY_LEN bytes");
            Vector {
                name: text_field(entry, "name"),
                produced_by: text_field(entry, "producedBy"),
                key,
                aad: unhex(&text_field(entry, "aad")),
                aad_fields: entry.get("aadFields").cloned(),
                chunk_size: uint_field(entry, "chunkSize") as usize,
                plaintext: unhex(&text_field(entry, "plaintext")),
                container: unhex(&text_field(entry, "container")),
            }
        })
        .collect()
}

#[test]
fn every_pinned_container_opens_to_its_plaintext() {
    for vector in load_vectors() {
        let opened = attachment::open(&vector.key, &vector.aad, &vector.container)
            .unwrap_or_else(|error| {
                panic!(
                    "{}: a container produced by {} did not open: {error:?}",
                    vector.name, vector.produced_by
                )
            });
        assert_eq!(
            opened, vector.plaintext,
            "{}: opened bytes differ from the pinned plaintext",
            vector.name
        );
        assert_eq!(
            plaintext_len(&vector.container),
            Some(vector.plaintext.len()),
            "{}: framing length mismatch",
            vector.name
        );
        assert_eq!(
            attachment::sealed_len(vector.plaintext.len(), vector.chunk_size),
            Some(vector.container.len()),
            "{}: container length must equal 16 + plaintext + chunks * 16",
            vector.name
        );
    }
}

#[test]
fn every_pinned_container_carries_the_documented_header() {
    for vector in load_vectors() {
        assert!(vector.container.len() >= ATTACHMENT_HEADER_LEN);
        assert_eq!(&vector.container[..4], &ATTACHMENT_MAGIC[..]);
        assert_eq!(vector.container[4], ATTACHMENT_FORMAT_VERSION);
        let header = parse_header(&vector.container)
            .unwrap_or_else(|error| panic!("{}: header: {error:?}", vector.name));
        assert_eq!(
            header.chunk_size, vector.chunk_size,
            "{}: header chunk size differs from the vector",
            vector.name
        );
    }
}

#[test]
fn containers_sealed_with_aad_v1_reproduce_the_aad_bytes() {
    let mut checked = 0;
    for vector in load_vectors() {
        let Some(fields) = vector.aad_fields.as_ref() else {
            continue;
        };
        checked += 1;
        let aad = AttachmentAad {
            object_id: text_field(fields, "objectID"),
            container_version: uint_field(fields, "containerVersion") as u32,
            chunk_size: uint_field(fields, "chunkSize") as u32,
            ciphertext_length: uint_field(fields, "ciphertextLength"),
            conversation_id: text_field(fields, "conversationID"),
            sender_user_id: text_field(fields, "senderUserID"),
            sender_device_id: text_field(fields, "senderDeviceID"),
            attachment_index: uint_field(fields, "attachmentIndex"),
        };
        let encoded = aad
            .encode()
            .unwrap_or_else(|error| panic!("{}: encode aad: {error:?}", vector.name));
        assert_eq!(
            encoded, vector.aad,
            "{}: the container's associated data is not the AAD v1 encoding of its fields",
            vector.name
        );
    }
    assert!(checked > 0, "no vector carries aadFields");
}

#[test]
fn pinned_containers_reject_a_wrong_key_aad_and_truncation() {
    for vector in load_vectors() {
        let mut other_key = vector.key;
        other_key[0] ^= 0x01;
        assert!(
            attachment::open(&other_key, &vector.aad, &vector.container).is_err(),
            "{}: a wrong key opened the container",
            vector.name
        );

        let mut other_aad = vector.aad.clone();
        other_aad.push(0x00);
        assert!(
            attachment::open(&vector.key, &other_aad, &vector.container).is_err(),
            "{}: a wrong associated data opened the container",
            vector.name
        );

        let mut truncated = vector.container.clone();
        truncated.pop();
        assert!(
            attachment::open(&vector.key, &vector.aad, &truncated).is_err(),
            "{}: a truncated container opened",
            vector.name
        );

        let header_only = &vector.container[..ATTACHMENT_HEADER_LEN];
        assert!(
            attachment::open(&vector.key, &vector.aad, header_only).is_err(),
            "{}: a header-only container opened",
            vector.name
        );
    }
}

#[test]
fn sealing_the_same_input_again_differs_but_opens() {
    for vector in load_vectors() {
        if vector.chunk_size != 64 {
            continue;
        }
        let resealed = attachment::seal(&vector.key, &vector.aad, &vector.plaintext, vector.chunk_size)
            .unwrap_or_else(|error| panic!("{}: seal: {error:?}", vector.name));
        assert_ne!(
            resealed, vector.container,
            "{}: resealing reproduced the pinned container, the nonce prefix is not fresh",
            vector.name
        );
        assert_ne!(
            resealed[9..16],
            vector.container[9..16],
            "{}: the nonce prefix was reused",
            vector.name
        );
        assert_eq!(resealed.len(), vector.container.len());
        let opened = attachment::open(&vector.key, &vector.aad, &resealed)
            .unwrap_or_else(|error| panic!("{}: open the resealed container: {error:?}", vector.name));
        assert_eq!(opened, vector.plaintext);
    }
}