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
/// A key handle is unknown or was already released.
pub const E2EE_ERR_INVALID_HANDLE: i32 = -10;
/// A secret seed is not 32 bytes.
pub const E2EE_ERR_INVALID_SEED_LEN: i32 = -11;
/// An Ed25519 public key is not 32 bytes.
pub const E2EE_ERR_INVALID_PUBLIC_KEY_LEN: i32 = -12;
/// An Ed25519 signature is not 64 bytes.
pub const E2EE_ERR_INVALID_SIGNATURE_LEN: i32 = -13;
/// The signature does not verify, or the public key is not a valid point.
pub const E2EE_ERR_SIGNATURE_INVALID: i32 = -14;
/// The key registry lock was poisoned by a previous panic.
pub const E2EE_ERR_REGISTRY_POISONED: i32 = -15;
/// An attachment container is malformed: wrong magic, unsupported version,
/// truncated structure or a framing that does not add up.
pub const E2EE_ERR_INVALID_FORMAT: i32 = -16;
/// A chunk size is outside the supported range.
pub const E2EE_ERR_INVALID_CHUNK_SIZE: i32 = -17;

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
    InvalidHandle,
    InvalidSeedLen(usize),
    InvalidPublicKeyLen(usize),
    InvalidSignatureLen(usize),
    SignatureInvalid,
    RegistryPoisoned,
    InvalidFormat,
    InvalidChunkSize(usize),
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
            Error::InvalidHandle => E2EE_ERR_INVALID_HANDLE,
            Error::InvalidSeedLen(_) => E2EE_ERR_INVALID_SEED_LEN,
            Error::InvalidPublicKeyLen(_) => E2EE_ERR_INVALID_PUBLIC_KEY_LEN,
            Error::InvalidSignatureLen(_) => E2EE_ERR_INVALID_SIGNATURE_LEN,
            Error::SignatureInvalid => E2EE_ERR_SIGNATURE_INVALID,
            Error::RegistryPoisoned => E2EE_ERR_REGISTRY_POISONED,
            Error::InvalidFormat => E2EE_ERR_INVALID_FORMAT,
            Error::InvalidChunkSize(_) => E2EE_ERR_INVALID_CHUNK_SIZE,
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
            Error::InvalidHandle => f.write_str("invalid key handle"),
            Error::InvalidSeedLen(n) => write!(f, "invalid seed length {n}"),
            Error::InvalidPublicKeyLen(n) => write!(f, "invalid public key length {n}"),
            Error::InvalidSignatureLen(n) => write!(f, "invalid signature length {n}"),
            Error::SignatureInvalid => f.write_str("signature verification failed"),
            Error::RegistryPoisoned => f.write_str("key registry poisoned"),
            Error::InvalidFormat => f.write_str("invalid attachment format"),
            Error::InvalidChunkSize(n) => write!(f, "invalid chunk size {n}"),
        }
    }
}

impl std::error::Error for Error {}
