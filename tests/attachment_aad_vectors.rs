//! Cross-language known-answer tests for the attachment AAD.
//!
//! The golden vectors in `docs/protocol/attachment-aad-vectors.json` were
//! derived independently of both implementations. This test proves that the
//! Rust reference encoder reproduces the same bytes, that the bytes have the
//! structure the specification fixes, and that the ciphertext length in every
//! vector agrees with the container length formula of `crate::attachment`.

use std::fs;
use std::path::PathBuf;

use serde_json::Value as JsonValue;

use e2ee_crypto_core::attachment;
use e2ee_crypto_core::attachment_aad::{
    AadError, AttachmentAad, AAD_ELEMENT_COUNT, AAD_VERSION, CONTAINER_VERSION_V1, MAX_CHUNK_SIZE,
    MAX_OBJECT_ID_LEN, MIN_CIPHERTEXT_LENGTH, MIN_OBJECT_ID_LEN,
};

const EXPECTED_VERSION: &str = "openim.attachment.aad.v1";

struct Vector {
    name: String,
    object_id: String,
    container_version: u32,
    chunk_size: u32,
    plaintext_length: u64,
    ciphertext_length: u64,
    conversation_id: String,
    sender_user_id: String,
    sender_device_id: String,
    attachment_index: u64,
    aad: Vec<u8>,
}

fn vectors_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("docs")
        .join("protocol")
        .join("attachment-aad-vectors.json")
}

fn unhex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    assert_eq!(digits.len() % 2, 0, "odd number of hex digits");
    digits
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
        root.get("aadVersion").and_then(JsonValue::as_str),
        Some(EXPECTED_VERSION),
        "aadVersion must match the specification"
    );
    assert_eq!(AAD_VERSION, EXPECTED_VERSION, "the constant must match the specification");

    let entries = root
        .get("vectors")
        .and_then(JsonValue::as_array)
        .expect("vectors array");
    assert!(!entries.is_empty(), "vectors file carries no vector");

    entries
        .iter()
        .map(|entry| Vector {
            name: text_field(entry, "name"),
            object_id: text_field(entry, "objectID"),
            container_version: uint_field(entry, "containerVersion") as u32,
            chunk_size: uint_field(entry, "chunkSize") as u32,
            plaintext_length: uint_field(entry, "plaintextLength"),
            ciphertext_length: uint_field(entry, "ciphertextLength"),
            conversation_id: text_field(entry, "conversationID"),
            sender_user_id: text_field(entry, "senderUserID"),
            sender_device_id: text_field(entry, "senderDeviceID"),
            attachment_index: uint_field(entry, "attachmentIndex"),
            aad: unhex(&text_field(entry, "aad")),
        })
        .collect()
}

impl Vector {
    fn aad_struct(&self) -> AttachmentAad {
        AttachmentAad {
            object_id: self.object_id.clone(),
            container_version: self.container_version,
            chunk_size: self.chunk_size,
            ciphertext_length: self.ciphertext_length,
            conversation_id: self.conversation_id.clone(),
            sender_user_id: self.sender_user_id.clone(),
            sender_device_id: self.sender_device_id.clone(),
            attachment_index: self.attachment_index,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Elem {
    Text(String),
    Uint(u64),
}

fn read_head(bytes: &[u8], pos: &mut usize) -> (u8, u64) {
    let first = bytes[*pos];
    *pos += 1;
    let major = first >> 5;
    let extra = first & 0x1f;
    let value = match extra {
        0..=23 => extra as u64,
        24 => {
            let v = bytes[*pos] as u64;
            *pos += 1;
            v
        }
        25 => {
            let v = u16::from_be_bytes([bytes[*pos], bytes[*pos + 1]]) as u64;
            *pos += 2;
            v
        }
        26 => {
            let v = u32::from_be_bytes([
                bytes[*pos],
                bytes[*pos + 1],
                bytes[*pos + 2],
                bytes[*pos + 3],
            ]) as u64;
            *pos += 4;
            v
        }
        27 => {
            let v = u64::from_be_bytes([
                bytes[*pos],
                bytes[*pos + 1],
                bytes[*pos + 2],
                bytes[*pos + 3],
                bytes[*pos + 4],
                bytes[*pos + 5],
                bytes[*pos + 6],
                bytes[*pos + 7],
            ]);
            *pos += 8;
            v
        }
        other => panic!("indefinite or reserved length {other} is not allowed"),
    };
    (major, value)
}

/// Decodes the outer array with a reader that shares no code with the encoder.
fn decode_array(bytes: &[u8]) -> Vec<Elem> {
    let mut pos = 0usize;
    let (major, len) = read_head(bytes, &mut pos);
    assert_eq!(major, 4, "the AAD must be a CBOR array");
    let mut out = Vec::new();
    for _ in 0..len {
        let (major, value) = read_head(bytes, &mut pos);
        match major {
            0 => out.push(Elem::Uint(value)),
            3 => {
                let n = value as usize;
                let text = std::str::from_utf8(&bytes[pos..pos + n])
                    .expect("text element must be UTF-8")
                    .to_string();
                pos += n;
                out.push(Elem::Text(text));
            }
            other => panic!("unexpected major type {other}"),
        }
    }
    assert_eq!(pos, bytes.len(), "trailing bytes after the AAD array");
    out
}

#[test]
fn golden_vectors_match_the_rust_encoder() {
    for vector in load_vectors() {
        let encoded = vector
            .aad_struct()
            .encode()
            .unwrap_or_else(|error| panic!("{}: encode failed: {error:?}", vector.name));
        assert_eq!(
            encoded, vector.aad,
            "{}: the Rust encoder disagrees with the golden vector",
            vector.name
        );
    }
}

#[test]
fn golden_vectors_have_the_specified_structure() {
    for vector in load_vectors() {
        let elements = decode_array(&vector.aad);
        assert_eq!(
            elements.len(),
            AAD_ELEMENT_COUNT,
            "{}: the AAD must hold exactly {AAD_ELEMENT_COUNT} elements",
            vector.name
        );
        assert_eq!(elements[0], Elem::Text(AAD_VERSION.to_string()));
        assert_eq!(elements[1], Elem::Text(vector.object_id.clone()));
        assert_eq!(elements[2], Elem::Uint(vector.container_version as u64));
        assert_eq!(elements[3], Elem::Uint(vector.chunk_size as u64));
        assert_eq!(elements[4], Elem::Uint(vector.ciphertext_length));
        assert_eq!(elements[5], Elem::Text(vector.conversation_id.clone()));
        assert_eq!(elements[6], Elem::Text(vector.sender_user_id.clone()));
        assert_eq!(elements[7], Elem::Text(vector.sender_device_id.clone()));
        assert_eq!(elements[8], Elem::Uint(vector.attachment_index));
    }
}

#[test]
fn golden_vectors_agree_with_the_container_length_formula() {
    for vector in load_vectors() {
        let sealed = attachment::sealed_len(
            usize::try_from(vector.plaintext_length).expect("plaintext length fits usize"),
            vector.chunk_size as usize,
        )
        .unwrap_or_else(|| panic!("{}: sealed_len refused the vector", vector.name));
        assert_eq!(
            sealed as u64, vector.ciphertext_length,
            "{}: ciphertextLength must equal 16 + plaintext + chunks * 16",
            vector.name
        );
    }
}

#[test]
fn an_invalid_aad_is_refused() {
    let base = AttachmentAad {
        object_id: "k3Jd9xQvT7mZpL2wR8nYcB4hF6sA1uE5gD0iWqXz".to_string(),
        container_version: CONTAINER_VERSION_V1,
        chunk_size: 65536,
        ciphertext_length: 1048864,
        conversation_id: "sg_7c1f2a9b4d6e8035".to_string(),
        sender_user_id: "u_alice".to_string(),
        sender_device_id: "d_5f0c9a2b7e4d8163".to_string(),
        attachment_index: 0,
    };

    let mut cases: Vec<(&str, AttachmentAad, AadError)> = Vec::new();

    let mut empty_object_id = base.clone();
    empty_object_id.object_id = String::new();
    cases.push(("empty object id", empty_object_id, AadError::InvalidObjectId));

    let mut short_object_id = base.clone();
    short_object_id.object_id = "a".repeat(MIN_OBJECT_ID_LEN - 1);
    cases.push(("short object id", short_object_id, AadError::InvalidObjectId));

    let mut long_object_id = base.clone();
    long_object_id.object_id = "a".repeat(MAX_OBJECT_ID_LEN + 1);
    cases.push(("long object id", long_object_id, AadError::InvalidObjectId));

    let mut charset_object_id = base.clone();
    charset_object_id.object_id = format!("{}!", "a".repeat(MIN_OBJECT_ID_LEN));
    cases.push(("object id charset", charset_object_id, AadError::InvalidObjectId));

    let mut separator_object_id = base.clone();
    separator_object_id.object_id = format!("{}/", "a".repeat(MIN_OBJECT_ID_LEN - 1));
    cases.push(("object id separator", separator_object_id, AadError::InvalidObjectId));

    let mut version_zero = base.clone();
    version_zero.container_version = 0;
    cases.push(("container version zero", version_zero, AadError::UnsupportedContainerVersion));

    let mut version_two = base.clone();
    version_two.container_version = 2;
    cases.push(("container version two", version_two, AadError::UnsupportedContainerVersion));

    let mut chunk_zero = base.clone();
    chunk_zero.chunk_size = 0;
    cases.push(("chunk size zero", chunk_zero, AadError::InvalidChunkSize));

    let mut chunk_too_large = base.clone();
    chunk_too_large.chunk_size = MAX_CHUNK_SIZE + 1;
    cases.push(("chunk size above the maximum", chunk_too_large, AadError::InvalidChunkSize));

    let mut length_zero = base.clone();
    length_zero.ciphertext_length = 0;
    cases.push(("ciphertext length zero", length_zero, AadError::InvalidCiphertextLength));

    let mut length_too_small = base.clone();
    length_too_small.ciphertext_length = MIN_CIPHERTEXT_LENGTH - 1;
    cases.push((
        "ciphertext length below a header and one tag",
        length_too_small,
        AadError::InvalidCiphertextLength,
    ));

    let mut empty_conversation = base.clone();
    empty_conversation.conversation_id = String::new();
    cases.push(("empty conversation id", empty_conversation, AadError::EmptyIdentifier));

    let mut empty_user = base.clone();
    empty_user.sender_user_id = String::new();
    cases.push(("empty sender user id", empty_user, AadError::EmptyIdentifier));

    let mut empty_device = base.clone();
    empty_device.sender_device_id = String::new();
    cases.push(("empty sender device id", empty_device, AadError::EmptyIdentifier));

    for (name, aad, want) in cases {
        assert_eq!(aad.validate(), Err(want.clone()), "{name}: validate must refuse");
        assert!(aad.encode().is_err(), "{name}: encode must refuse");
    }
}
