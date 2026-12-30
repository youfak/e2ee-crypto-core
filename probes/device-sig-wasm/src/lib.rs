//! Probe: does the wasm32 target agree with native on the device signature
//! golden vectors? It embeds the same 9 vectors as
//! docs/protocol/device-signature-vectors.json and returns a bitmask so a JS
//! host can compare the result with the native runner without any glue.
//!
//! Bits 0..9  : Ed25519 verification passed (ed25519-dalek, verify_strict).
//! Bits 9..18 : signature input is canonical definite-length CBOR.
//! Bits 18..27: tampered input / tampered signature / wrong key rejected.

use ciborium::Value;
use ed25519_dalek::{Signature, VerifyingKey};

const VECTORS: [(&str, &str, &str, &str); 9] = [
    (
        "device.authorize",
        "79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664",
        "92746f70656e696d2e6465766963652e7369672e76316765643235353139706465766963652e617574686f72697a656874656e616e742d3166757365722d31646f702d311b0000018bcfe568001b0000018bcfe65260686465766963652d31686465766963652d32582001010101010101010101010101010101010101010101010101010101010101015820020202020202020202020202020202020202020202020202020202020202020258200303030303030303030303030303030303030303030303030303030303030303016b6368616c6c656e67652d31582009090909090909090909090909090909090909090909090909090909090909096973657373696f6e2d3107",
        "f36ab45d5588595e4b36195aaa9c0bb947e60cd50607ca231cbb36dd97c267251f2dc4f1d699532a824bcfb07f19e3939f5cdf42ca8da6ce4bad53d34ff7c00d",
    ),
    (
        "device.directory-entry",
        "79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664",
        "8f746f70656e696d2e6465766963652e7369672e76316765643235353139766465766963652e6469726563746f72792d656e7472796874656e616e742d3166757365722d31646f702d311b0000018bcfe568001b0000018bcfe65260686465766963652d31582001010101010101010101010101010101010101010101010101010101010101015820020202020202020202020202020202020202020202020202020202020202020258200404040404040404040404040404040404040404040404040404040404040404182a5820030303030303030303030303030303030303030303030303030303030303030301",
        "780a5777d9a6bf5f205f337151d39febab1c5c4f609f67c0baed660ebe4540fb37443f8989f4083b8c551f9ac58962b2e1f2761843d744663fd095e5cbdf6905",
    ),
    (
        "device.key-package",
        "79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664",
        "8f746f70656e696d2e6465766963652e7369672e76316765643235353139726465766963652e6b65792d7061636b6167656874656e616e742d3166757365722d31646f702d311b0000018bcfe568001b0000018bcfe65260686465766963652d31646b702d31667369676e616c697369676e616c2d7631f558200b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b01",
        "dab671e8fb8a2cb9d2a93e88a0ed9291d8f7c1f25556963587a9fbdc347744a9b4b0a8e089469fefff583e915ebed4359d08124f726118624e353e02a1e0df04",
    ),
    (
        "device.key-package-fetch",
        "79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664",
        "8f746f70656e696d2e6465766963652e7369672e7631676564323535313978186465766963652e6b65792d7061636b6167652d66657463686874656e616e742d3166757365722d31646f702d311b0000018bcfe568001b0000018bcfe65260686465766963652d3166757365722d32686465766963652d32667369676e616c697369676e616c2d7631f501",
        "fc79bc55b0b1cf8334fcd537b05a2ff088b25ae911d9f7bd643656e9790cfea69cdfdd26de41c2561b2655c1b013f1de72b1fc71a10ca28a78524eccc5cfb004",
    ),
    (
        "device.register",
        "79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664",
        "8e746f70656e696d2e6465766963652e7369672e763167656432353531396f6465766963652e72656769737465726874656e616e742d3166757365722d31646f702d311b0000018bcfe568001b0000018bcfe65260686465766963652d325820010101010101010101010101010101010101010101010101010101010101010158200202020202020202020202020202020202020202020202020202020202020202582003030303030303030303030303030303030303030303030303030303030303030101",
        "70181924e61c0df919a9064587cd1a539f27cf30c965addc988432297c47670fb847946307a57dd01a20abdcf2ef7f98a99629de79cfc7054ec4607a4e2c5d0c",
    ),
    (
        "device.revoke",
        "79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664",
        "8e746f70656e696d2e6465766963652e7369672e763167656432353531396d6465766963652e7265766f6b656874656e616e742d3166757365722d31646f702d311b0000018bcfe568001b0000018bcfe65260686465766963652d31686465766963652d3207f5f46b6c6f737420646576696365",
        "d7b49d5973fb015ab839c55b50bb833d1875ededccc7fcd294cb8ee2ccc141b66cd4be64a8f39e309a4cbb0bfe1e2fc00f5a20302c697923d8e93f012b17800d",
    ),
    (
        "device.rotate",
        "79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664",
        "8e746f70656e696d2e6465766963652e7369672e763167656432353531396d6465766963652e726f746174656874656e616e742d3166757365722d31646f702d311b0000018bcfe568001b0000018bcfe65260686465766963652d310102582001010101010101010101010101010101010101010101010101010101010101015820020202020202020202020202020202020202020202020202020202020202020258200303030303030303030303030303030303030303030303030303030303030303",
        "adf41a7de14885d1f263185d7f129d4b789800e5cb1c39b9d2c18a71ab3b578c4a501fb53c71eabad7b3be67d0003d42c82fba1419de7bb7ebfe82118108e809",
    ),
    (
        "device.token-binding",
        "79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664",
        "8b746f70656e696d2e6465766963652e7369672e76316765643235353139746465766963652e746f6b656e2d62696e64696e676874656e616e742d3166757365722d31646f702d311b0000018bcfe568001b0000018bcfe65260686465766963652d310101",
        "7a7e1f0796feadc76478de225c5dc055098ef221fd8b162f7a4cb2c5172c2e724c6096d141caeddff8f161caf1fa7071fac57c2ef00ac21c7b9012a45bfd9b08",
    ),
    (
        "directory.checkpoint",
        "79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664",
        "8c746f70656e696d2e6465766963652e7369672e76316765643235353139746469726563746f72792e636865636b706f696e746874656e616e742d3166757365722d31646f702d311b0000018bcfe568001b0000018bcfe6526007182a58200a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a696469722d6b65792d31",
        "bba6d247a6827bb00a914e1a1bff51f8b5136e7168808abc9c666fe3de9d90925a91105cdb2ceaa51478ab298e4fff1ca027479ecabd040be9ea52a8b437e30d",
    ),
];

/// RFC 8032 TEST 1 public key: valid point, unrelated to the golden vectors.
const UNRELATED_PUBLIC_KEY: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";

fn unhex(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    assert!(bytes.len() % 2 == 0, "odd hex length");
    bytes
        .chunks(2)
        .map(|pair| {
            let hi = (pair[0] as char).to_digit(16).expect("hex") as u8;
            let lo = (pair[1] as char).to_digit(16).expect("hex") as u8;
            (hi << 4) | lo
        })
        .collect()
}

fn key_from_hex(text: &str) -> VerifyingKey {
    let bytes: [u8; 32] = unhex(text).try_into().expect("public key length");
    VerifyingKey::from_bytes(&bytes).expect("valid Ed25519 point")
}

fn signature_from_hex(text: &str) -> Signature {
    let bytes: [u8; 64] = unhex(text).try_into().expect("signature length");
    Signature::from_bytes(&bytes)
}

fn is_canonical_cbor(input: &[u8]) -> bool {
    let Ok(value) = ciborium::de::from_reader::<Value, _>(input) else {
        return false;
    };
    let mut reencoded = Vec::new();
    if ciborium::ser::into_writer(&value, &mut reencoded).is_err() {
        return false;
    }
    if reencoded != input {
        return false;
    }
    matches!(value, Value::Array(_))
}

/// Computes the 27-bit check mask described at the top of the file.
pub fn run_checks() -> u32 {
    let unrelated = key_from_hex(UNRELATED_PUBLIC_KEY);
    let mut verify_bits = 0u32;
    let mut cbor_bits = 0u32;
    let mut reject_bits = 0u32;

    for (index, (domain, public_key, input_hex, signature_hex)) in VECTORS.iter().enumerate() {
        let _ = domain;
        let input = unhex(input_hex);
        let key = key_from_hex(public_key);
        let signature = signature_from_hex(signature_hex);

        if key.verify_strict(&input, &signature).is_ok() {
            verify_bits |= 1 << index;
        }
        if is_canonical_cbor(&input) {
            cbor_bits |= 1 << index;
        }

        let mut tampered = input.clone();
        tampered[0] ^= 0x01;
        let mut bad_signature = unhex(signature_hex);
        bad_signature[0] ^= 0x01;

        let tampered_rejected = key.verify_strict(&tampered, &signature).is_err();
        let signature_rejected =
            key.verify_strict(&input, &Signature::from_bytes(
                &bad_signature.try_into().expect("signature length"),
            ))
            .is_err();
        let wrong_key_rejected = unrelated.verify_strict(&input, &signature).is_err();

        if tampered_rejected && signature_rejected && wrong_key_rejected {
            reject_bits |= 1 << index;
        }
    }

    verify_bits | (cbor_bits << 9) | (reject_bits << 18)
}

/// Raw WASM export; takes no arguments and returns the 27-bit mask.
#[no_mangle]
pub extern "C" fn run() -> u32 {
    run_checks()
}
