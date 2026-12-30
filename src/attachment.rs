//! Attachment encryption (AGENTS.md section 16).
//!
//! An attachment is encrypted on the client before it is uploaded, under a
//! fresh random key per object. The chunked AEAD is the STREAM construction
//! for online authenticated encryption (Hoang, Kreymer and Rogaway,
//! <https://eprint.iacr.org/2015/189.pdf>), as implemented by the RustCrypto
//! `aead` crate in `aead::stream` with `StreamBE32`.
//!
//! This module implements no primitive, no mode and no key schedule of its
//! own. It defines the container framing around that reviewed implementation,
//! the argument validation and the failure behaviour the boundary needs.
//!
//! # Container, format version 1
//!
//! ```text
//! offset  size  field
//! 0       4     magic, "E2AT"
//! 4       1     format version, currently 1
//! 5       4     chunk size in bytes, u32 big endian
//! 9       7     nonce prefix, random per attachment
//! 16      ...   chunks, each one `ciphertext || tag(16)`
//! ```
//!
//! The plaintext is split into chunks of `chunk_size` bytes. Every chunk except
//! the last one is sealed as a non-final STREAM segment; the last chunk carries
//! the remainder and is **always present, even when it is empty**, and is the
//! only segment sealed with the STREAM last-block flag. A container therefore
//! holds `plaintext_len / chunk_size + 1` chunks.
//!
//! The 16 byte header is authenticated: it is prepended to the caller supplied
//! associated data and passed as AAD to every segment.
//!
//! # What the construction gives
//!
//! * Reordering, duplicating or dropping a chunk changes the segment counter,
//!   so the tag of the affected chunk fails.
//! * Truncation fails: only the final segment carries the last-block flag, so
//!   a stream that lost its tail cannot be closed.
//! * A segment sealed as non-final never verifies as the final one, so a
//!   truncated stream cannot be turned into a shorter valid stream.
//! * The key is random per attachment and the nonce prefix is random per
//!   attachment, so nonces never repeat across objects.
//!
//! # What it does not give
//!
//! The container does not say which conversation, sender or attachment id the
//! object belongs to. That binding is the caller's job: pass it as associated
//! data. An empty AAD is accepted and loses that binding.

use ::aead::stream::{DecryptorBE32, EncryptorBE32, Nonce as StreamNonce, StreamBE32};
use ::aead::Payload;
use chacha20poly1305::{ChaCha20Poly1305, Key};
use zeroize::Zeroize;

use crate::error::Error;
use crate::rng;

/// Magic of every attachment container.
pub const ATTACHMENT_MAGIC: [u8; 4] = *b"E2AT";
/// Container format version this build writes and accepts.
pub const ATTACHMENT_FORMAT_VERSION: u8 = 1;
/// Length of the container header in bytes.
pub const ATTACHMENT_HEADER_LEN: usize = 16;
/// Length of the random nonce prefix in the header.
pub const ATTACHMENT_NONCE_PREFIX_LEN: usize = 7;
/// Length of an attachment key in bytes.
pub const ATTACHMENT_KEY_LEN: usize = 32;
/// Length of the authentication tag appended to every chunk.
pub const ATTACHMENT_TAG_LEN: usize = 16;
/// Chunk size used when the caller does not choose one.
pub const ATTACHMENT_DEFAULT_CHUNK_SIZE: usize = 64 * 1024;
/// Smallest accepted chunk size.
pub const ATTACHMENT_MIN_CHUNK_SIZE: usize = 1;
/// Largest accepted chunk size.
pub const ATTACHMENT_MAX_CHUNK_SIZE: usize = 1024 * 1024;
/// Largest number of chunks a container may hold.
///
/// The STREAM counter is a `u32` and its maximum value is reserved, so a
/// container may hold at most `u32::MAX - 1` segments.
pub const ATTACHMENT_MAX_CHUNKS: u64 = (u32::MAX - 1) as u64;

type Stream = StreamBE32<ChaCha20Poly1305>;
type StreamNonceArray = StreamNonce<ChaCha20Poly1305, Stream>;

/// Rejects a chunk size outside the supported range.
pub fn validate_chunk_size(chunk_size: usize) -> Result<(), Error> {
    if !(ATTACHMENT_MIN_CHUNK_SIZE..=ATTACHMENT_MAX_CHUNK_SIZE).contains(&chunk_size) {
        return Err(Error::InvalidChunkSize(chunk_size));
    }
    Ok(())
}

/// Generates a fresh attachment key from the crate randomness source.
///
/// There is no weaker fallback: on `wasm32-unknown-unknown` the bytes come
/// from the host import declared in [`crate::rng`], and a failing source
/// returns [`Error::RngFailure`] with the buffer wiped.
pub fn generate_key() -> Result<[u8; ATTACHMENT_KEY_LEN], Error> {
    let mut key = [0u8; ATTACHMENT_KEY_LEN];
    if let Err(e) = rng::fill(&mut key) {
        crate::aead::wipe(&mut key);
        return Err(e);
    }
    Ok(key)
}

/// A parsed container header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// Plaintext bytes per non-final chunk.
    pub chunk_size: usize,
    /// Random nonce prefix of this container.
    pub prefix: [u8; ATTACHMENT_NONCE_PREFIX_LEN],
}

fn build_header(
    chunk_size: usize,
    prefix: &[u8; ATTACHMENT_NONCE_PREFIX_LEN],
) -> [u8; ATTACHMENT_HEADER_LEN] {
    let mut header = [0u8; ATTACHMENT_HEADER_LEN];
    header[0..4].copy_from_slice(&ATTACHMENT_MAGIC);
    header[4] = ATTACHMENT_FORMAT_VERSION;
    header[5..9].copy_from_slice(&(chunk_size as u32).to_be_bytes());
    header[9..ATTACHMENT_HEADER_LEN].copy_from_slice(prefix);
    header
}

/// Parses and validates a container header.
///
/// Every problem in a received header is reported as [`Error::InvalidFormat`],
/// including an out-of-range chunk size: a received container must not tell a
/// caller which field was wrong.
pub fn parse_header(bytes: &[u8]) -> Result<Header, Error> {
    if bytes.len() < ATTACHMENT_HEADER_LEN {
        return Err(Error::InvalidFormat);
    }
    if bytes[..4] != ATTACHMENT_MAGIC[..] {
        return Err(Error::InvalidFormat);
    }
    if bytes[4] != ATTACHMENT_FORMAT_VERSION {
        return Err(Error::InvalidFormat);
    }
    let chunk_size = u32::from_be_bytes([bytes[5], bytes[6], bytes[7], bytes[8]]) as usize;
    if validate_chunk_size(chunk_size).is_err() {
        return Err(Error::InvalidFormat);
    }
    let mut prefix = [0u8; ATTACHMENT_NONCE_PREFIX_LEN];
    prefix.copy_from_slice(&bytes[9..ATTACHMENT_HEADER_LEN]);
    Ok(Header { chunk_size, prefix })
}

/// Exact length of the container produced for `plaintext_len`.
///
/// Returns `None` when the chunk size is out of range, when the container
/// would hold more than [`ATTACHMENT_MAX_CHUNKS`] chunks, or when the length
/// does not fit in the address space.
pub fn sealed_len(plaintext_len: usize, chunk_size: usize) -> Option<usize> {
    if validate_chunk_size(chunk_size).is_err() {
        return None;
    }
    let chunks = (plaintext_len / chunk_size) as u64 + 1;
    if chunks > ATTACHMENT_MAX_CHUNKS {
        return None;
    }
    let len = ATTACHMENT_HEADER_LEN as u64;
    let len = len.checked_add(plaintext_len as u64)?;
    let len = len.checked_add(chunks.checked_mul(ATTACHMENT_TAG_LEN as u64)?)?;
    usize::try_from(len).ok()
}

/// Exact plaintext length of a well formed container.
///
/// Returns `None` when the header is invalid or the framing does not add up,
/// which is the same condition under which decryption refuses to start.
pub fn plaintext_len(ciphertext: &[u8]) -> Option<usize> {
    let header = parse_header(ciphertext).ok()?;
    let body = &ciphertext[ATTACHMENT_HEADER_LEN..];
    let chunk_cipher_len = header.chunk_size.checked_add(ATTACHMENT_TAG_LEN)?;
    let mut offset = 0usize;
    let mut total = 0usize;
    let mut chunks = 0u64;
    while offset < body.len() {
        let remaining = body.len() - offset;
        if remaining < ATTACHMENT_TAG_LEN {
            return None;
        }
        let take = core::cmp::min(chunk_cipher_len, remaining);
        total = total.checked_add(take - ATTACHMENT_TAG_LEN)?;
        offset += take;
        chunks += 1;
        if chunks > ATTACHMENT_MAX_CHUNKS {
            return None;
        }
    }
    if chunks == 0 {
        return None;
    }
    Some(total)
}

/// Streaming encryptor.
///
/// The header is written into `out` by the first call to [`Encryptor::update`]
/// or [`Encryptor::finish`], so a caller cannot forget it.
pub struct Encryptor {
    inner: Option<EncryptorBE32<ChaCha20Poly1305>>,
    aad: Vec<u8>,
    header: [u8; ATTACHMENT_HEADER_LEN],
    chunk_size: usize,
    pending: Vec<u8>,
    chunks: u64,
    started: bool,
}

impl Encryptor {
    /// Creates an encryptor with a fresh random nonce prefix.
    pub fn new(
        key: &[u8; ATTACHMENT_KEY_LEN],
        aad: &[u8],
        chunk_size: usize,
    ) -> Result<Self, Error> {
        validate_chunk_size(chunk_size)?;
        let mut prefix = [0u8; ATTACHMENT_NONCE_PREFIX_LEN];
        rng::fill(&mut prefix)?;
        let header = build_header(chunk_size, &prefix);
        let mut full_aad = Vec::with_capacity(ATTACHMENT_HEADER_LEN + aad.len());
        full_aad.extend_from_slice(&header);
        full_aad.extend_from_slice(aad);
        let nonce = StreamNonceArray::from_slice(&prefix);
        let inner = EncryptorBE32::<ChaCha20Poly1305>::new(Key::from_slice(key), nonce);
        Ok(Self {
            inner: Some(inner),
            aad: full_aad,
            header,
            chunk_size,
            pending: Vec::with_capacity(chunk_size),
            chunks: 0,
            started: false,
        })
    }

    /// The container header this encryptor writes.
    pub fn header(&self) -> &[u8; ATTACHMENT_HEADER_LEN] {
        &self.header
    }

    fn ensure_header(&mut self, out: &mut Vec<u8>) {
        if !self.started {
            out.extend_from_slice(&self.header);
            self.started = true;
        }
    }

    fn reserve(&self, chunks_after: u64) -> Result<(), Error> {
        if self.chunks + 1 + chunks_after > ATTACHMENT_MAX_CHUNKS {
            return Err(Error::LengthOverflow);
        }
        Ok(())
    }

    fn emit_next(&mut self, out: &mut Vec<u8>) -> Result<(), Error> {
        // One more chunk, the final one, must still fit after this one.
        self.reserve(1)?;
        let inner = self.inner.as_mut().ok_or(Error::InvalidFormat)?;
        let sealed = inner
            .encrypt_next(Payload {
                msg: &self.pending,
                aad: &self.aad,
            })
            .map_err(|_| Error::AeadFailure)?;
        out.extend_from_slice(&sealed);
        self.pending.zeroize();
        self.chunks += 1;
        Ok(())
    }

    /// Appends the encryption of `data` to `out`.
    pub fn update(&mut self, mut data: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
        self.ensure_header(out);
        while !data.is_empty() {
            let space = self.chunk_size - self.pending.len();
            let take = core::cmp::min(space, data.len());
            self.pending.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.pending.len() == self.chunk_size {
                self.emit_next(out)?;
            }
        }
        Ok(())
    }

    /// Seals the final chunk, which may be empty, and consumes the encryptor.
    pub fn finish(mut self, out: &mut Vec<u8>) -> Result<(), Error> {
        self.ensure_header(out);
        self.reserve(0)?;
        let inner = self.inner.take().ok_or(Error::InvalidFormat)?;
        let sealed = inner
            .encrypt_last(Payload {
                msg: &self.pending,
                aad: &self.aad,
            })
            .map_err(|_| Error::AeadFailure)?;
        out.extend_from_slice(&sealed);
        self.pending.zeroize();
        self.chunks += 1;
        Ok(())
    }
}

impl Drop for Encryptor {
    fn drop(&mut self) {
        self.pending.zeroize();
    }
}

/// Streaming decryptor.
///
/// A chunk is only decrypted once it is known not to be the last one, because
/// the final segment must be opened with the last-block flag. The decryptor
/// therefore holds back at most one chunk.
pub struct Decryptor {
    inner: Option<DecryptorBE32<ChaCha20Poly1305>>,
    aad: Vec<u8>,
    chunk_cipher_len: usize,
    pending: Vec<u8>,
    chunks: u64,
}

impl Decryptor {
    /// Creates a decryptor from the container header.
    ///
    /// `header` must hold at least [`ATTACHMENT_HEADER_LEN`] bytes; only the
    /// first 16 are used.
    pub fn new(key: &[u8; ATTACHMENT_KEY_LEN], aad: &[u8], header: &[u8]) -> Result<Self, Error> {
        let parsed = parse_header(header)?;
        let mut full_aad = Vec::with_capacity(ATTACHMENT_HEADER_LEN + aad.len());
        full_aad.extend_from_slice(&header[..ATTACHMENT_HEADER_LEN]);
        full_aad.extend_from_slice(aad);
        let nonce = StreamNonceArray::from_slice(&parsed.prefix);
        let inner = DecryptorBE32::<ChaCha20Poly1305>::new(Key::from_slice(key), nonce);
        Ok(Self {
            inner: Some(inner),
            aad: full_aad,
            chunk_cipher_len: parsed.chunk_size + ATTACHMENT_TAG_LEN,
            pending: Vec::new(),
            chunks: 0,
        })
    }

    fn emit_next(&mut self, chunk: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
        if self.chunks + 1 >= ATTACHMENT_MAX_CHUNKS {
            return Err(Error::LengthOverflow);
        }
        let inner = self.inner.as_mut().ok_or(Error::InvalidFormat)?;
        let plaintext = inner
            .decrypt_next(Payload {
                msg: chunk,
                aad: &self.aad,
            })
            .map_err(|_| Error::AeadFailure)?;
        out.extend_from_slice(&plaintext);
        self.chunks += 1;
        Ok(())
    }

    /// Appends the decryption of `data` to `out`.
    ///
    /// On failure the bytes this call appended to `out` are wiped, so a caller
    /// never keeps a partially decrypted attachment.
    pub fn update(&mut self, data: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
        let before = out.len();
        self.pending.extend_from_slice(data);
        while self.pending.len() > self.chunk_cipher_len {
            let chunk: Vec<u8> = self.pending.drain(..self.chunk_cipher_len).collect();
            if let Err(e) = self.emit_next(&chunk, out) {
                crate::aead::wipe(&mut out[before..]);
                return Err(e);
            }
        }
        Ok(())
    }

    /// Opens the final chunk and consumes the decryptor.
    ///
    /// On failure the bytes this decryptor appended to `out` are wiped.
    pub fn finish(mut self, out: &mut Vec<u8>) -> Result<(), Error> {
        let before = out.len();
        if self.pending.len() < ATTACHMENT_TAG_LEN || self.pending.len() > self.chunk_cipher_len {
            crate::aead::wipe(&mut out[before..]);
            return Err(Error::InvalidFormat);
        }
        let inner = match self.inner.take() {
            Some(inner) => inner,
            None => {
                crate::aead::wipe(&mut out[before..]);
                return Err(Error::InvalidFormat);
            }
        };
        match inner.decrypt_last(Payload {
            msg: &self.pending,
            aad: &self.aad,
        }) {
            Ok(plaintext) => {
                out.extend_from_slice(&plaintext);
                self.chunks += 1;
                Ok(())
            }
            Err(_) => {
                crate::aead::wipe(&mut out[before..]);
                Err(Error::AeadFailure)
            }
        }
    }
}

/// Encrypts `plaintext` into a complete container.
///
/// `chunk_size` must be within [`ATTACHMENT_MIN_CHUNK_SIZE`] and
/// [`ATTACHMENT_MAX_CHUNK_SIZE`].
pub fn seal(
    key: &[u8; ATTACHMENT_KEY_LEN],
    aad: &[u8],
    plaintext: &[u8],
    chunk_size: usize,
) -> Result<Vec<u8>, Error> {
    let mut encryptor = Encryptor::new(key, aad, chunk_size)?;
    let mut out = Vec::with_capacity(sealed_len(plaintext.len(), chunk_size).unwrap_or(0));
    encryptor.update(plaintext, &mut out)?;
    encryptor.finish(&mut out)?;
    Ok(out)
}

/// Decrypts a complete container.
///
/// The returned buffer is wiped when the call fails, so a partially decrypted
/// attachment never survives a failed call.
pub fn open(
    key: &[u8; ATTACHMENT_KEY_LEN],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, Error> {
    if ciphertext.len() < ATTACHMENT_HEADER_LEN {
        return Err(Error::InvalidFormat);
    }
    let mut decryptor = Decryptor::new(key, aad, &ciphertext[..ATTACHMENT_HEADER_LEN])?;
    let mut out = Vec::new();
    let result = decryptor
        .update(&ciphertext[ATTACHMENT_HEADER_LEN..], &mut out)
        .and_then(|_| decryptor.finish(&mut out));
    match result {
        Ok(()) => Ok(out),
        Err(e) => {
            crate::aead::wipe(&mut out);
            Err(e)
        }
    }
}
