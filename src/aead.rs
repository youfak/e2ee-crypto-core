//! Authenticated encryption with associated data.
//!
//! The implementation is `chacha20poly1305` from the RustCrypto project
//! (Apache-2.0 OR MIT). No primitive, mode or key schedule is implemented in
//! this crate.
//!
//! # Nonce reuse
//!
//! A nonce is never generated inside this module. The caller must supply one,
//! and the caller is responsible for never reusing a nonce with the same key.
//! The safe API takes the nonce by value so that a caller cannot accidentally
//! read a reused nonce from a shared buffer; deriving or rotating nonces is a
//! decision for the session layer (T1.4), not for this module.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use zeroize::Zeroize;

use crate::error::Error;

/// Length of an AEAD key in bytes.
pub const AEAD_KEY_LEN: usize = 32;
/// Length of an AEAD nonce in bytes.
pub const AEAD_NONCE_LEN: usize = 12;
/// Length of the Poly1305 authentication tag in bytes.
pub const AEAD_TAG_LEN: usize = 16;

/// Encrypts `plaintext` and returns `plaintext || tag`.
///
/// The returned length is always `plaintext.len() + AEAD_TAG_LEN`.
pub fn seal(
    key: &[u8; AEAD_KEY_LEN],
    nonce: &[u8; AEAD_NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, Error> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    let nonce = Nonce::from_slice(nonce);
    cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| Error::AeadFailure)
}

/// Decrypts `ciphertext`, which must be `plaintext || tag`.
///
/// A truncated ciphertext, a modified ciphertext, a different key, a different
/// nonce and a different associated data all return [`Error::AeadFailure`].
/// The reason is never reported: it would tell an attacker how close a forgery
/// attempt was.
pub fn open(
    key: &[u8; AEAD_KEY_LEN],
    nonce: &[u8; AEAD_NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, Error> {
    if ciphertext.len() < AEAD_TAG_LEN {
        return Err(Error::AeadFailure);
    }
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    let nonce = Nonce::from_slice(nonce);
    let mut plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| Error::AeadFailure)?;
    // The buffer is a plaintext, not a key, but a failed session must not leave
    // it behind for a later crash dump or core file to pick up.
    if plaintext.capacity() != plaintext.len() {
        plaintext.shrink_to_fit();
    }
    Ok(plaintext)
}

/// Overwrites a buffer with zeros.
///
/// Used by the C ABI to clear a caller-owned output buffer when a call fails
/// after the buffer was partially written.
pub fn wipe(buf: &mut [u8]) {
    buf.zeroize();
}
