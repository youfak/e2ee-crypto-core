//! Regenerates the pinned attachment containers used by
//! `tests/attachment_vectors.rs`.
//!
//! The container carries a random nonce prefix, so the vectors cannot be
//! computed inside the test: they are produced once here, printed as hex and
//! pasted into the test file. The key, the associated data and the plaintext
//! are fixed, so re-running this example shows whether the format is stable.
//!
//! ```bash
//! cargo +1.98.0-x86_64-pc-windows-gnu run --example attachment_vector
//! ```

use e2ee_crypto_core::attachment;

/// Fixed key: 0x00..=0x1f. It is a public test constant, never a real key.
const KEY: [u8; 32] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
];

/// Fixed associated data: the conversation, sender and attachment binding.
const AAD: &[u8] = b"openim.attachment.v1|conversation=s1|sender=u1|attachment=a1";

/// Chunk size of both pinned vectors.
const CHUNK: usize = 64;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

fn main() {
    for len in [150usize, 0usize] {
        let plaintext = pattern(len);
        let sealed = attachment::seal(&KEY, AAD, &plaintext, CHUNK).expect("seal");
        println!("plaintext_len = {len}");
        println!("container_len = {}", sealed.len());
        println!("container     = {}", hex(&sealed));
        println!("plaintext     = {}", hex(&plaintext));
        println!();
    }
}
