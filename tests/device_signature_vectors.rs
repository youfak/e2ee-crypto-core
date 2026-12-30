//! Cross-language known-answer tests for device trust signatures.
//!
//! Covers the Rust half of ADR 0004 mandatory tests 1-4:
//!   1. RFC 8032 Ed25519 test vectors (section 7.1, TEST 1/2/3).
//!   2. Verification with `ed25519-dalek` of every golden vector produced by
//!      the Go implementation in `docs/protocol/device-signature-vectors.json`.
//!   3. Deterministic CBOR structure of every signature input, proving the Go
//!      and Rust sides agree on the exact bytes.
//!   4. Rejection of tampered inputs, signatures and substituted public keys.

use std::fs;
use std::path::PathBuf;

use ciborium::Value;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde_json::Value as JsonValue;

const EXPECTED_VERSION: &str = "openim.device.sig.v1";
const EXPECTED_ALGORITHM: &str = "ed25519";

/// CBOR element kinds permitted inside a signature input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Text,
    Bytes,
    Uint,
    Bool,
    UintArray,
    OptionArray,
}

/// Shared prefix: version, algorithm, domain, tenant, user, operation,
/// issuedAt, expiresAt (spec section 3).
const PREFIX: [Kind; 8] = [
    Kind::Text,
    Kind::Text,
    Kind::Text,
    Kind::Text,
    Kind::Text,
    Kind::Text,
    Kind::Uint,
    Kind::Uint,
];

/// Operation-specific tails in the exact order given by the signed-input spec
/// (section 4). The tests assert both the length and the kind of every element.
const DOMAINS: [(&str, &[Kind]); 10] = [
    (
        "device.register",
        &[
            Kind::Text,
            Kind::Bytes,
            Kind::Bytes,
            Kind::Bytes,
            Kind::Uint,
            Kind::Uint,
        ],
    ),
    (
        "device.authorize",
        &[
            Kind::Text,
            Kind::Text,
            Kind::Bytes,
            Kind::Bytes,
            Kind::Bytes,
            Kind::Uint,
            Kind::Text,
            Kind::Bytes,
            Kind::Text,
            Kind::Uint,
        ],
    ),
    (
        "device.revoke",
        &[
            Kind::Text,
            Kind::Text,
            Kind::Uint,
            Kind::Bool,
            Kind::Bool,
            Kind::Text,
        ],
    ),
    (
        "device.rotate",
        &[
            Kind::Text,
            Kind::Uint,
            Kind::Uint,
            Kind::Bytes,
            Kind::Bytes,
            Kind::Bytes,
        ],
    ),
    (
        "device.directory-entry",
        &[
            Kind::Text,
            Kind::Bytes,
            Kind::Bytes,
            Kind::Bytes,
            Kind::Uint,
            Kind::Bytes,
            Kind::Uint,
        ],
    ),
    (
        "device.token-binding",
        &[Kind::Text, Kind::Uint, Kind::Uint],
    ),
    (
        "directory.checkpoint",
        &[Kind::Uint, Kind::Uint, Kind::Bytes, Kind::Text],
    ),
    (
        "device.key-package",
        &[
            Kind::Text,
            Kind::Text,
            Kind::Text,
            Kind::Text,
            Kind::Bool,
            Kind::Bytes,
            Kind::Uint,
        ],
    ),
    (
        "device.key-package-fetch",
        &[
            Kind::Text,
            Kind::Text,
            Kind::Text,
            Kind::Text,
            Kind::Text,
            Kind::Bool,
            Kind::Uint,
        ],
    ),
    (
        "device.capability-report",
        &[
            Kind::Text,
            Kind::Uint,
            Kind::Uint,
            Kind::Text,
            Kind::Text,
            Kind::Text,
            Kind::Text,
            Kind::Text,
            Kind::UintArray,
            Kind::OptionArray,
            Kind::Bool,
        ],
    ),
];

/// RFC 8032 section 7.1 Ed25519 test vectors TEST 1, TEST 2 and TEST 3.
struct Rfc8032Vector {
    secret: &'static str,
    public: &'static str,
    message: &'static str,
    signature: &'static str,
}

const RFC8032: [Rfc8032Vector; 3] = [
    Rfc8032Vector {
        secret: "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        public: "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        message: "",
        signature: "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
                    5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    },
    Rfc8032Vector {
        secret: "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        public: "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        message: "72",
        signature: "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
                    085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    },
    Rfc8032Vector {
        secret: "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        public: "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        message: "af82",
        signature: "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac\
                    18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    },
];

struct Vector {
    domain: String,
    public_key: Vec<u8>,
    input: Vec<u8>,
    signature: Vec<u8>,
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

fn vectors_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("docs")
        .join("protocol")
        .join("device-signature-vectors.json")
}

fn hex_field(object: &JsonValue, key: &str) -> Vec<u8> {
    let text = object
        .get(key)
        .and_then(JsonValue::as_str)
        .unwrap_or_else(|| panic!("missing string field `{key}`"));
    unhex(text)
}

fn load_vectors() -> Vec<Vector> {
    let path = vectors_path();
    let raw = fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()));
    let root: JsonValue = serde_json::from_str(&raw).expect("vectors JSON must parse");

    assert_eq!(
        root.get("signatureAlgorithm").and_then(JsonValue::as_str),
        Some(EXPECTED_ALGORITHM),
        "signatureAlgorithm must be ed25519"
    );
    assert_eq!(
        root.get("signatureInputVersion")
            .and_then(JsonValue::as_str),
        Some(EXPECTED_VERSION),
        "signatureInputVersion must match the spec"
    );

    let entries = root
        .get("vectors")
        .and_then(JsonValue::as_array)
        .expect("vectors array");

    entries
        .iter()
        .map(|entry| {
            let domain = entry
                .get("domain")
                .and_then(JsonValue::as_str)
                .expect("vector domain")
                .to_owned();
            Vector {
                domain,
                public_key: hex_field(entry, "publicKey"),
                input: hex_field(entry, "input"),
                signature: hex_field(entry, "signature"),
            }
        })
        .collect()
}

fn verifying_key(bytes: &[u8]) -> VerifyingKey {
    let key: [u8; 32] = bytes
        .try_into()
        .expect("Ed25519 public key must be 32 bytes");
    VerifyingKey::from_bytes(&key).expect("public key must be a valid Ed25519 point")
}

fn signature(bytes: &[u8]) -> Signature {
    let raw: [u8; 64] = bytes
        .try_into()
        .expect("Ed25519 signature must be 64 bytes");
    Signature::from_bytes(&raw)
}

fn expected_tail(domain: &str) -> &'static [Kind] {
    DOMAINS
        .iter()
        .find(|(name, _)| *name == domain)
        .map(|(_, tail)| *tail)
        .unwrap_or_else(|| panic!("unknown signature domain `{domain}`"))
}

fn kind_of(value: &Value) -> Kind {
    match value {
        Value::Text(_) => Kind::Text,
        Value::Bytes(_) => Kind::Bytes,
        Value::Integer(number) => {
            assert!(
                i128::from(*number) >= 0,
                "signature inputs must use unsigned integers"
            );
            Kind::Uint
        }
        Value::Bool(_) => Kind::Bool,
        Value::Float(_) => panic!("float is forbidden in signature inputs"),
        Value::Map(_) => panic!("map is forbidden in signature inputs"),
        Value::Tag(_, _) => panic!("tag is forbidden in signature inputs"),
        Value::Null => panic!("null is forbidden in signature inputs"),
        Value::Array(items) => {
            let all_uint = items
                .iter()
                .all(|item| matches!(item, Value::Integer(number) if i128::from(*number) >= 0));
            let all_option = !items.is_empty()
                && items.iter().all(|item| match item {
                    Value::Array(pair) => {
                        pair.len() == 2
                            && matches!(&pair[0], Value::Text(_))
                            && matches!(&pair[1], Value::Bool(_))
                    }
                    _ => false,
                });
            if !items.is_empty() && all_uint {
                Kind::UintArray
            } else if all_option {
                Kind::OptionArray
            } else {
                panic!("unexpected nested array in signature input: {value:?}")
            }
        }
        _ => panic!("unexpected CBOR value in signature input"),
    }
}

fn text_of(value: &Value) -> &str {
    match value {
        Value::Text(text) => text.as_str(),
        other => panic!("expected text string, found {other:?}"),
    }
}

/// Decodes a signature input and proves it is canonical definite-length CBOR:
/// ciborium re-encodes arrays, strings and integers with minimal definite
/// headers, so byte-for-byte equality rules out indefinite-length items and
/// non-minimal integers in the original vector.
fn canonical_cbor(input: &[u8]) -> Value {
    let value: Value =
        ciborium::de::from_reader(input).expect("signature input must be valid CBOR");
    let mut reencoded = Vec::new();
    ciborium::ser::into_writer(&value, &mut reencoded).expect("CBOR re-encoding");
    assert_eq!(
        reencoded, input,
        "signature input is not canonical definite-length CBOR"
    );
    value
}

#[test]
fn rfc8032_known_answer_vectors() {
    for (index, vector) in RFC8032.iter().enumerate() {
        let test_number = index + 1;
        let secret: [u8; 32] = unhex(vector.secret)
            .try_into()
            .expect("RFC secret key must be 32 bytes");
        let expected_public: [u8; 32] = unhex(vector.public)
            .try_into()
            .expect("RFC public key must be 32 bytes");
        let expected_signature: [u8; 64] = unhex(vector.signature)
            .try_into()
            .expect("RFC signature must be 64 bytes");
        let message = unhex(vector.message);

        let signing_key = SigningKey::from_bytes(&secret);
        assert_eq!(
            signing_key.verifying_key().to_bytes(),
            expected_public,
            "RFC 8032 TEST {test_number}: derived public key"
        );

        let produced = signing_key.sign(&message);
        assert_eq!(
            produced.to_bytes(),
            expected_signature,
            "RFC 8032 TEST {test_number}: signature bytes"
        );

        let verifying = VerifyingKey::from_bytes(&expected_public).expect("RFC public key");
        let parsed = Signature::from_bytes(&expected_signature);
        verifying
            .verify_strict(&message, &parsed)
            .unwrap_or_else(|error| panic!("RFC 8032 TEST {test_number}: verify failed: {error}"));
    }
}

#[test]
fn golden_vectors_verify_with_ed25519_dalek() {
    let vectors = load_vectors();
    assert_eq!(
        vectors.len(),
        DOMAINS.len(),
        "expected exactly one vector per domain"
    );

    for (domain, _) in DOMAINS {
        let count = vectors.iter().filter(|v| v.domain == domain).count();
        assert_eq!(count, 1, "expected exactly one vector for domain {domain}");
    }

    for vector in &vectors {
        let domain = &vector.domain;
        assert_eq!(
            vector.public_key.len(),
            32,
            "domain {domain}: public key length"
        );
        assert_eq!(
            vector.signature.len(),
            64,
            "domain {domain}: signature length"
        );

        let key = verifying_key(&vector.public_key);
        let sig = signature(&vector.signature);
        key.verify_strict(&vector.input, &sig)
            .unwrap_or_else(|error| panic!("domain {domain}: signature must verify: {error}"));
    }
}

#[test]
fn golden_inputs_are_canonical_cbor_arrays() {
    let vectors = load_vectors();

    for vector in &vectors {
        let domain = &vector.domain;
        let value = canonical_cbor(&vector.input);

        let items = match &value {
            Value::Array(items) => items,
            other => panic!("domain {domain}: root must be an array, found {other:?}"),
        };

        let mut expected: Vec<Kind> = PREFIX.to_vec();
        expected.extend_from_slice(expected_tail(domain));
        assert_eq!(
            items.len(),
            expected.len(),
            "domain {domain}: signature input element count"
        );

        for (index, item) in items.iter().enumerate() {
            assert_eq!(
                kind_of(item),
                expected[index],
                "domain {domain}: element {index} kind"
            );
        }

        assert_eq!(
            text_of(&items[0]),
            EXPECTED_VERSION,
            "domain {domain}: element 0"
        );
        assert_eq!(
            text_of(&items[1]),
            EXPECTED_ALGORITHM,
            "domain {domain}: element 1"
        );
        assert_eq!(
            text_of(&items[2]),
            domain.as_str(),
            "domain {domain}: element 2"
        );
    }
}

#[test]
fn tampered_input_signature_and_wrong_key_are_rejected() {
    let vectors = load_vectors();
    // RFC 8032 TEST 1 public key: a valid but unrelated Ed25519 key.
    let unrelated_bytes: [u8; 32] = unhex(RFC8032[0].public)
        .try_into()
        .expect("RFC public key must be 32 bytes");
    let unrelated = VerifyingKey::from_bytes(&unrelated_bytes).expect("RFC public key");

    for vector in &vectors {
        let domain = &vector.domain;
        let key = verifying_key(&vector.public_key);
        let sig = signature(&vector.signature);

        let last = vector.input.len() - 1;
        for index in [0, vector.input.len() / 2, last] {
            let mut tampered = vector.input.clone();
            tampered[index] ^= 0x01;
            assert!(
                key.verify_strict(&tampered, &sig).is_err(),
                "domain {domain}: tampered input byte {index} must be rejected"
            );
        }

        let mut bad_signature = vector.signature.clone();
        bad_signature[0] ^= 0x01;
        let bad_signature = signature(&bad_signature);
        assert!(
            key.verify_strict(&vector.input, &bad_signature).is_err(),
            "domain {domain}: tampered signature must be rejected"
        );

        assert!(
            unrelated.verify_strict(&vector.input, &sig).is_err(),
            "domain {domain}: unrelated public key must be rejected"
        );
    }
}

#[test]
fn vectors_file_declares_expected_metadata() {
    let path = vectors_path();
    let raw = fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()));
    let root: JsonValue = serde_json::from_str(&raw).expect("vectors JSON must parse");
    let algorithm = root
        .get("signatureAlgorithm")
        .and_then(JsonValue::as_str)
        .expect("signatureAlgorithm");
    let version = root
        .get("signatureInputVersion")
        .and_then(JsonValue::as_str)
        .expect("signatureInputVersion");
    assert_eq!(algorithm, EXPECTED_ALGORITHM);
    assert_eq!(version, EXPECTED_VERSION);
}
/// The wasm probe hardcodes the golden vectors so it can run without file
/// access. This guard fails when the probe and the canonical vectors file
/// drift apart, so ADR 0004 mandatory test 3 (native/WASM consistency) can
/// never silently verify stale inputs.
#[test]
fn wasm_probe_vectors_match_canonical_vectors() {
    let probe_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("probes")
        .join("device-sig-wasm")
        .join("src")
        .join("lib.rs");
    let probe_src = fs::read_to_string(&probe_path)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", probe_path.display()));

    let vectors = load_vectors();
    assert_eq!(
        vectors.len(),
        10,
        "canonical vector count changed; the wasm probe must be updated"
    );
    assert!(
        probe_src.contains("[(&str, &str, &str, &str); 10]"),
        "probe VECTORS declaration changed; update this guard"
    );

    for vector in &vectors {
        assert!(
            probe_src.contains(vector.domain.as_str()),
            "probe is stale: domain {} is missing",
            vector.domain
        );
        for (label, bytes) in [
            ("publicKey", &vector.public_key),
            ("input", &vector.input),
            ("signature", &vector.signature),
        ] {
            let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
            assert!(
                probe_src.contains(&hex),
                "probe is stale: domain {} {label} not found in {}",
                vector.domain,
                probe_path.display()
            );
        }
    }
}
