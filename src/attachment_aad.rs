//! Attachment associated data (AAD), version 1.
//!
//! Independent reference implementation of
//! `docs/protocol/attachment-aad-v1.md`. It exists so the Go encoder in
//! `Open-IM-SDK-Core/pkg/attachmentaad` and this implementation can be
//! checked against the same golden vectors from two independent code bases.
//!
//! This module is an encoding helper, not cryptography: the container is
//! sealed and opened by `crate::attachment`, which receives these bytes as
//! associated data. The specification is a draft pending maintainer review,
//! and nothing here uploads, downloads or binds an attachment.
//!
//! # Determinism
//!
//! The encoding is a single definite-length CBOR array of text strings and
//! unsigned integers, in the fixed order of the specification. Maps, floats,
//! tags, booleans, byte strings, negative integers and indefinite-length
//! items cannot be produced at all, because the encoder has no code path for
//! them. Integers use the shortest form.
//!
//! # UTF-8
//!
//! The Go encoder has to reject text that is not valid UTF-8. A Rust
//! `String` cannot hold such text, so this implementation has no
//! `InvalidUtf8` case: the guarantee is structural here and checked
//! explicitly there.

/// The only AAD version this build writes and accepts.
pub const AAD_VERSION: &str = "openim.attachment.aad.v1";

/// Number of elements of the outer array, fixed by the specification.
pub const AAD_ELEMENT_COUNT: usize = 9;

/// The only container version version 1 of the AAD accepts.
pub const CONTAINER_VERSION_V1: u32 = 1;
/// Bounds of the plaintext bytes per non-final chunk.
pub const MIN_CHUNK_SIZE: u32 = 1;
pub const MAX_CHUNK_SIZE: u32 = 1024 * 1024;
/// Container header length and per-chunk tag length.
pub const HEADER_LEN: u64 = 16;
pub const TAG_LEN: u64 = 16;
/// A header plus at least one tag: the last chunk always exists.
pub const MIN_CIPHERTEXT_LENGTH: u64 = HEADER_LEN + TAG_LEN;
/// Bounds of the opaque object reference.
pub const MIN_OBJECT_ID_LEN: usize = 32;
pub const MAX_OBJECT_ID_LEN: usize = 128;

/// Why an AAD must not be produced.
///
/// No variant carries a field value: an error must not become a place where
/// an identifier or a length leaks into a log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AadError {
    InvalidObjectId,
    UnsupportedContainerVersion,
    InvalidChunkSize,
    InvalidCiphertextLength,
    EmptyIdentifier,
}

/// The associated data of one attachment object.
///
/// The field set is fixed by `docs/protocol/attachment-aad-v1.md` section 3.
/// No lifecycle field, key, file name, MIME type, plaintext hash or media
/// attribute may be added.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachmentAad {
    pub object_id: String,
    pub container_version: u32,
    pub chunk_size: u32,
    pub ciphertext_length: u64,
    pub conversation_id: String,
    pub sender_user_id: String,
    pub sender_device_id: String,
    pub attachment_index: u64,
}

impl AttachmentAad {
    /// Reports whether the AAD may be encoded.
    ///
    /// Every rule of the specification's section 4 that can be checked here
    /// is enforced. A violation is refused; nothing is trimmed, padded,
    /// defaulted or downgraded.
    pub fn validate(&self) -> Result<(), AadError> {
        validate_object_id(&self.object_id)?;
        if self.container_version != CONTAINER_VERSION_V1 {
            return Err(AadError::UnsupportedContainerVersion);
        }
        if self.chunk_size < MIN_CHUNK_SIZE || self.chunk_size > MAX_CHUNK_SIZE {
            return Err(AadError::InvalidChunkSize);
        }
        if self.ciphertext_length < MIN_CIPHERTEXT_LENGTH {
            return Err(AadError::InvalidCiphertextLength);
        }
        if self.conversation_id.is_empty()
            || self.sender_user_id.is_empty()
            || self.sender_device_id.is_empty()
        {
            return Err(AadError::EmptyIdentifier);
        }
        Ok(())
    }

    /// Returns the deterministic CBOR bytes of the AAD.
    ///
    /// An invalid AAD yields no bytes at all, so a caller can never seal or
    /// open an object with an unbound or malformed context.
    pub fn encode(&self) -> Result<Vec<u8>, AadError> {
        self.validate()?;
        let mut out = Vec::new();
        push_head(&mut out, 4, AAD_ELEMENT_COUNT as u64);
        push_text(&mut out, AAD_VERSION);
        push_text(&mut out, &self.object_id);
        push_head(&mut out, 0, u64::from(self.container_version));
        push_head(&mut out, 0, u64::from(self.chunk_size));
        push_head(&mut out, 0, self.ciphertext_length);
        push_text(&mut out, &self.conversation_id);
        push_text(&mut out, &self.sender_user_id);
        push_text(&mut out, &self.sender_device_id);
        push_head(&mut out, 0, self.attachment_index);
        Ok(out)
    }
}

/// Enforces the opaque reference shape of ADR 0009 section 2.22 item 3.
fn validate_object_id(id: &str) -> Result<(), AadError> {
    let bytes = id.as_bytes();
    if bytes.len() < MIN_OBJECT_ID_LEN || bytes.len() > MAX_OBJECT_ID_LEN {
        return Err(AadError::InvalidObjectId);
    }
    let allowed = bytes
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-' || *byte == b'_');
    if !allowed {
        return Err(AadError::InvalidObjectId);
    }
    Ok(())
}

/// Appends a CBOR head in the shortest form.
fn push_head(out: &mut Vec<u8>, major: u8, value: u64) {
    let prefix = major << 5;
    if value < 24 {
        out.push(prefix | value as u8);
    } else if value <= 0xff {
        out.push(prefix | 24);
        out.push(value as u8);
    } else if value <= 0xffff {
        out.push(prefix | 25);
        out.extend_from_slice(&(value as u16).to_be_bytes());
    } else if value <= 0xffff_ffff {
        out.push(prefix | 26);
        out.extend_from_slice(&(value as u32).to_be_bytes());
    } else {
        out.push(prefix | 27);
        out.extend_from_slice(&value.to_be_bytes());
    }
}

/// Appends a definite-length text string; the length is the byte length.
fn push_text(out: &mut Vec<u8>, text: &str) {
    push_head(out, 3, text.len() as u64);
    out.extend_from_slice(text.as_bytes());
}
