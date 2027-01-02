//! Streaming attachment container handles for the C ABI (AGENTS.md section 16).
//!
//! A large attachment is sealed and opened in pieces, so a host never has to
//! hold a whole object in memory. Each stream lives behind an opaque integer
//! handle that is never reused, exactly like the device handles of the other
//! registries: a released handle can only produce [`Error::InvalidHandle`] and
//! never a dangling pointer.
//!
//! The output of a stream accumulates inside the handle and is drained by
//! [`take`], so a caller never has to predict the length of a piece.
//!
//! This module implements no cryptography: every operation is delegated to
//! [`crate::attachment`].

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock, RwLock};

use crate::aead;
use crate::attachment::{Decryptor, Encryptor, ATTACHMENT_KEY_LEN};
use crate::error::Error;

/// One streaming container, in either direction.
enum Stream {
    Seal(Sealer),
    Open(Opener),
}

/// A sealer that emits container bytes into `out`.
struct Sealer {
    inner: Option<Encryptor>,
    out: Vec<u8>,
}

/// An opener that emits plaintext into `out`.
struct Opener {
    inner: Option<Decryptor>,
    out: Vec<u8>,
}

struct Registry {
    next: AtomicU64,
    streams: RwLock<HashMap<u64, Mutex<Stream>>>,
}

fn registry() -> &'static Registry {
    static REGISTRY: OnceLock<Registry> = OnceLock::new();
    REGISTRY.get_or_init(|| Registry {
        // Handles start at 1 so that 0 can be used as an "unset" value.
        next: AtomicU64::new(1),
        streams: RwLock::new(HashMap::new()),
    })
}

fn insert(stream: Stream) -> Result<u64, Error> {
    let handle = registry().next.fetch_add(1, Ordering::Relaxed);
    let mut streams = registry()
        .streams
        .write()
        .map_err(|_| Error::RegistryPoisoned)?;
    streams.insert(handle, Mutex::new(stream));
    Ok(handle)
}

fn with_stream<F, T>(handle: u64, f: F) -> Result<T, Error>
where
    F: FnOnce(&mut Stream) -> Result<T, Error>,
{
    let streams = registry()
        .streams
        .read()
        .map_err(|_| Error::RegistryPoisoned)?;
    let stream = streams.get(&handle).ok_or(Error::InvalidHandle)?;
    let mut stream = stream.lock().map_err(|_| Error::RegistryPoisoned)?;
    f(&mut stream)
}

fn key_array(key: &[u8]) -> Result<[u8; ATTACHMENT_KEY_LEN], Error> {
    if key.len() != ATTACHMENT_KEY_LEN {
        return Err(Error::InvalidKeyLen(key.len()));
    }
    let mut arr = [0u8; ATTACHMENT_KEY_LEN];
    arr.copy_from_slice(key);
    Ok(arr)
}

/// Creates a sealer with a fresh random nonce prefix.
pub(crate) fn sealer_new(key: &[u8], aad: &[u8], chunk_size: usize) -> Result<u64, Error> {
    let mut key_arr = key_array(key)?;
    let encryptor = Encryptor::new(&key_arr, aad, chunk_size);
    aead::wipe(&mut key_arr[..]);
    insert(Stream::Seal(Sealer {
        inner: Some(encryptor?),
        out: Vec::new(),
    }))
}

/// Seals one piece. The container bytes it produces wait in the handle.
pub(crate) fn sealer_update(handle: u64, data: &[u8]) -> Result<(), Error> {
    with_stream(handle, |stream| match stream {
        Stream::Seal(sealer) => {
            let inner = sealer.inner.as_mut().ok_or(Error::InvalidHandle)?;
            inner.update(data, &mut sealer.out)
        }
        Stream::Open(_) => Err(Error::InvalidHandle),
    })
}

/// Seals the final chunk. The sealer is consumed; the handle stays until it
/// is released, so the remaining output can still be drained.
pub(crate) fn sealer_finish(handle: u64) -> Result<(), Error> {
    with_stream(handle, |stream| match stream {
        Stream::Seal(sealer) => {
            let inner = sealer.inner.take().ok_or(Error::InvalidHandle)?;
            inner.finish(&mut sealer.out)
        }
        Stream::Open(_) => Err(Error::InvalidHandle),
    })
}

/// Creates an opener from the container header.
pub(crate) fn opener_new(key: &[u8], aad: &[u8], header: &[u8]) -> Result<u64, Error> {
    let mut key_arr = key_array(key)?;
    let decryptor = Decryptor::new(&key_arr, aad, header);
    aead::wipe(&mut key_arr[..]);
    insert(Stream::Open(Opener {
        inner: Some(decryptor?),
        out: Vec::new(),
    }))
}

/// Opens one piece. On any failure every plaintext byte the handle holds is
/// wiped, so a partially decrypted object never leaves this module.
pub(crate) fn opener_update(handle: u64, data: &[u8]) -> Result<(), Error> {
    with_stream(handle, |stream| match stream {
        Stream::Open(opener) => {
            let inner = opener.inner.as_mut().ok_or(Error::InvalidHandle)?;
            let result = inner.update(data, &mut opener.out);
            if result.is_err() {
                aead::wipe(&mut opener.out);
            }
            result
        }
        Stream::Seal(_) => Err(Error::InvalidHandle),
    })
}

/// Opens the final chunk and consumes the opener.
pub(crate) fn opener_finish(handle: u64) -> Result<(), Error> {
    with_stream(handle, |stream| match stream {
        Stream::Open(opener) => {
            let inner = opener.inner.take().ok_or(Error::InvalidHandle)?;
            let result = inner.finish(&mut opener.out);
            if result.is_err() {
                aead::wipe(&mut opener.out);
            }
            result
        }
        Stream::Seal(_) => Err(Error::InvalidHandle),
    })
}

/// Copies at most `out.len()` pending bytes into `out` and removes them from
/// the handle. It returns the number of bytes copied; zero means the handle
/// has nothing pending.
pub(crate) fn take(handle: u64, out: &mut [u8]) -> Result<usize, Error> {
    with_stream(handle, |stream| {
        let pending = match stream {
            Stream::Seal(sealer) => &mut sealer.out,
            Stream::Open(opener) => &mut opener.out,
        };
        let n = core::cmp::min(out.len(), pending.len());
        out[..n].copy_from_slice(&pending[..n]);
        pending.drain(..n);
        Ok(n)
    })
}

/// Releases a handle. The plaintext an opener still holds is wiped.
pub(crate) fn release(handle: u64) -> Result<(), Error> {
    let mut streams = registry()
        .streams
        .write()
        .map_err(|_| Error::RegistryPoisoned)?;
    let stream = streams.remove(&handle).ok_or(Error::InvalidHandle)?;
    let mut stream = stream.lock().map_err(|_| Error::RegistryPoisoned)?;
    if let Stream::Open(opener) = &mut *stream {
        aead::wipe(&mut opener.out);
    }
    Ok(())
}
