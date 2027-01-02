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
/// A Signal account id or device id is invalid.
pub const E2EE_ERR_SIGNAL_INVALID_ADDRESS: i32 = -18;
/// A Signal pre-key bundle is malformed or fails validation.
pub const E2EE_ERR_SIGNAL_INVALID_BUNDLE: i32 = -19;
/// A Signal message is malformed or has an unsupported kind.
pub const E2EE_ERR_SIGNAL_INVALID_MESSAGE: i32 = -20;
/// No usable Signal session exists for the remote address.
pub const E2EE_ERR_SIGNAL_SESSION_NOT_FOUND: i32 = -21;
/// The remote Signal identity is not trusted.
pub const E2EE_ERR_SIGNAL_UNTRUSTED_IDENTITY: i32 = -22;
/// A Signal message could not be decrypted.
pub const E2EE_ERR_SIGNAL_DECRYPTION_FAILED: i32 = -23;
/// Any other Signal protocol operation failed.
pub const E2EE_ERR_SIGNAL_PROTOCOL_FAILURE: i32 = -24;
/// A timestamp is negative or outside the representable range.
pub const E2EE_ERR_SIGNAL_INVALID_TIMESTAMP: i32 = -25;
/// A persisted Signal state blob is malformed, of another version, or bound to
/// another account or device.
pub const E2EE_ERR_SIGNAL_INVALID_STATE: i32 = -26;
/// An MLS device identity is empty or longer than the boundary limit.
pub const E2EE_ERR_MLS_INVALID_IDENTITY: i32 = -27;
/// An MLS group id is empty or longer than the boundary limit.
pub const E2EE_ERR_MLS_INVALID_GROUP_ID: i32 = -28;
/// No MLS group state exists for the given group id.
pub const E2EE_ERR_MLS_GROUP_NOT_FOUND: i32 = -29;
/// MLS group state already exists for the given group id.
pub const E2EE_ERR_MLS_GROUP_EXISTS: i32 = -30;
/// An MLS Welcome could not be validated or matched to a KeyPackage held by
/// this device.
pub const E2EE_ERR_MLS_INVALID_WELCOME: i32 = -31;
/// No MLS member with the given identity is in the group.
pub const E2EE_ERR_MLS_MEMBER_NOT_FOUND: i32 = -32;
/// Incoming bytes are not a well-formed MLS message.
pub const E2EE_ERR_MLS_INVALID_MESSAGE: i32 = -33;
/// An MLS message was rejected: failed authentication, wrong group, wrong
/// epoch, forged or tampered ciphertext, or a replay.
pub const E2EE_ERR_MLS_MESSAGE_REJECTED: i32 = -34;
/// The MLS message kind is not handled by this boundary.
pub const E2EE_ERR_MLS_UNSUPPORTED_MESSAGE: i32 = -35;
/// Any other MLS protocol operation failed, without detail.
pub const E2EE_ERR_MLS_PROTOCOL_FAILURE: i32 = -36;
/// A persisted MLS device snapshot is malformed, of another version, or does
/// not contain the state it claims to contain.
pub const E2EE_ERR_MLS_INVALID_STATE: i32 = -37;
/// An MLS input or output exceeds a documented boundary limit.
pub const E2EE_ERR_MLS_LIMIT_EXCEEDED: i32 = -38;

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
    SignalInvalidAddress,
    SignalInvalidBundle,
    SignalInvalidMessage,
    SignalSessionNotFound,
    SignalUntrustedIdentity,
    SignalDecryptionFailed,
    SignalProtocolFailure,
    SignalInvalidTimestamp,
    SignalInvalidState,
    MlsInvalidIdentity,
    MlsInvalidGroupId,
    MlsGroupNotFound,
    MlsGroupExists,
    MlsInvalidWelcome,
    MlsMemberNotFound,
    MlsInvalidMessage,
    MlsMessageRejected,
    MlsUnsupportedMessage,
    MlsProtocolFailure,
    MlsInvalidState,
    MlsLimitExceeded,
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
            Error::SignalInvalidAddress => E2EE_ERR_SIGNAL_INVALID_ADDRESS,
            Error::SignalInvalidBundle => E2EE_ERR_SIGNAL_INVALID_BUNDLE,
            Error::SignalInvalidMessage => E2EE_ERR_SIGNAL_INVALID_MESSAGE,
            Error::SignalSessionNotFound => E2EE_ERR_SIGNAL_SESSION_NOT_FOUND,
            Error::SignalUntrustedIdentity => E2EE_ERR_SIGNAL_UNTRUSTED_IDENTITY,
            Error::SignalDecryptionFailed => E2EE_ERR_SIGNAL_DECRYPTION_FAILED,
            Error::SignalProtocolFailure => E2EE_ERR_SIGNAL_PROTOCOL_FAILURE,
            Error::SignalInvalidTimestamp => E2EE_ERR_SIGNAL_INVALID_TIMESTAMP,
            Error::SignalInvalidState => E2EE_ERR_SIGNAL_INVALID_STATE,
            Error::MlsInvalidIdentity => E2EE_ERR_MLS_INVALID_IDENTITY,
            Error::MlsInvalidGroupId => E2EE_ERR_MLS_INVALID_GROUP_ID,
            Error::MlsGroupNotFound => E2EE_ERR_MLS_GROUP_NOT_FOUND,
            Error::MlsGroupExists => E2EE_ERR_MLS_GROUP_EXISTS,
            Error::MlsInvalidWelcome => E2EE_ERR_MLS_INVALID_WELCOME,
            Error::MlsMemberNotFound => E2EE_ERR_MLS_MEMBER_NOT_FOUND,
            Error::MlsInvalidMessage => E2EE_ERR_MLS_INVALID_MESSAGE,
            Error::MlsMessageRejected => E2EE_ERR_MLS_MESSAGE_REJECTED,
            Error::MlsUnsupportedMessage => E2EE_ERR_MLS_UNSUPPORTED_MESSAGE,
            Error::MlsProtocolFailure => E2EE_ERR_MLS_PROTOCOL_FAILURE,
            Error::MlsInvalidState => E2EE_ERR_MLS_INVALID_STATE,
            Error::MlsLimitExceeded => E2EE_ERR_MLS_LIMIT_EXCEEDED,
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
            Error::SignalInvalidAddress => f.write_str("invalid signal address"),
            Error::SignalInvalidBundle => f.write_str("invalid signal pre key bundle"),
            Error::SignalInvalidMessage => f.write_str("invalid signal message"),
            Error::SignalSessionNotFound => f.write_str("signal session not found"),
            Error::SignalUntrustedIdentity => f.write_str("untrusted signal identity"),
            Error::SignalDecryptionFailed => f.write_str("signal decryption failed"),
            Error::SignalProtocolFailure => f.write_str("signal protocol failure"),
            Error::SignalInvalidTimestamp => f.write_str("invalid signal timestamp"),
            Error::SignalInvalidState => f.write_str("invalid signal state blob"),
            Error::MlsInvalidIdentity => f.write_str("invalid mls device identity"),
            Error::MlsInvalidGroupId => f.write_str("invalid mls group id"),
            Error::MlsGroupNotFound => f.write_str("mls group not found"),
            Error::MlsGroupExists => f.write_str("mls group already exists"),
            Error::MlsInvalidWelcome => f.write_str("invalid mls welcome"),
            Error::MlsMemberNotFound => f.write_str("mls member not found"),
            Error::MlsInvalidMessage => f.write_str("invalid mls message"),
            Error::MlsMessageRejected => f.write_str("mls message rejected"),
            Error::MlsUnsupportedMessage => f.write_str("unsupported mls message kind"),
            Error::MlsProtocolFailure => f.write_str("mls protocol failure"),
            Error::MlsInvalidState => f.write_str("invalid mls device state"),
            Error::MlsLimitExceeded => f.write_str("mls boundary limit exceeded"),
        }
    }
}

impl std::error::Error for Error {}
