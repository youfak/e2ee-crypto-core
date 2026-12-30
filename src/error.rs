//! Error codes shared by the safe API and the C ABI.

use core::fmt;

/// Status returned by every fallible entry point of the C ABI.
///
/// The values are part of the ABI and must never be renumbered.
pub const E2EE_ERR_OK: i32 = 0;
/// A required pointer argument was null.
pub const E2EE_ERR_NULL_POINTER: i32 = -1;
/// The caller supplied a buffer that cannot hold the result.
pub const E2EE_ERR_BUFFER_TOO_SMALL: i32 = -2;
/// The key length is not [`crate::aead::AEAD_KEY_LEN`].
pub const E2EE_ERR_INVALID_KEY_LEN: i32 = -3;
/// The nonce length is not [`crate::aead::AEAD_NONCE_LEN`].
pub const E2EE_ERR_INVALID_NONCE_LEN: i32 = -4;
/// The ciphertext is shorter than the authentication tag, or authentication
/// failed. The two cases are reported identically on purpose: distinguishing
/// them would tell an attacker where a forgery attempt went wrong.
pub const E2EE_ERR_AEAD_FAILURE: i32 = -5;
/// The randomness source failed.
pub const E2EE_ERR_RNG_FAILURE: i32 = -6;
/// A panic was caught at the boundary.
pub const E2EE_ERR_PANIC: i32 = -7;
/// The host and the library disagree about the ABI version.
pub const E2EE_ERR_ABI_MISMATCH: i32 = -8;
/// The length of an input does not fit in the platform's address space.
pub const E2EE_ERR_LENGTH_OVERFLOW: i32 = -9;

/// Error type of the safe Rust API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    NullPointer,
    BufferTooSmall,
    InvalidKeyLen(usize),
    InvalidNonceLen(usize),
    AeadFailure,
    RngFailure,
    Panic,
    AbiMismatch,
    LengthOverflow,
}

impl Error {
    /// The ABI status code for this error.
    pub const fn code(self) -> i32 {
        match self {
            Error::NullPointer => E2EE_ERR_NULL_POINTER,
            Error::BufferTooSmall => E2EE_ERR_BUFFER_TOO_SMALL,
            Error::InvalidKeyLen(_) => E2EE_ERR_INVALID_KEY_LEN,
            Error::InvalidNonceLen(_) => E2EE_ERR_INVALID_NONCE_LEN,
            Error::AeadFailure => E2EE_ERR_AEAD_FAILURE,
            Error::RngFailure => E2EE_ERR_RNG_FAILURE,
            Error::Panic => E2EE_ERR_PANIC,
            Error::AbiMismatch => E2EE_ERR_ABI_MISMATCH,
            Error::LengthOverflow => E2EE_ERR_LENGTH_OVERFLOW,
        }
    }
}

impl fmt::Display for Error {
    /// Deliberately never renders key material, plaintext or ciphertext.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NullPointer => f.write_str("null pointer"),
            Error::BufferTooSmall => f.write_str("output buffer too small"),
            Error::InvalidKeyLen(n) => write!(f, "invalid key length {n}"),
            Error::InvalidNonceLen(n) => write!(f, "invalid nonce length {n}"),
            Error::AeadFailure => f.write_str("aead failure"),
            Error::RngFailure => f.write_str("rng failure"),
            Error::Panic => f.write_str("panic caught at the boundary"),
            Error::AbiMismatch => f.write_str("abi mismatch"),
            Error::LengthOverflow => f.write_str("length overflow"),
        }
    }
}

impl std::error::Error for Error {}
