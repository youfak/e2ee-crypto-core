//! Ed25519 (RFC 8032) device identity keys.
//!
//! The implementation is `ed25519-dalek` (BSD-3-Clause). No signature, key
//! derivation or hash is implemented in this crate.
//!
//! # Why handles
//!
//! Private material must not travel to Go, JavaScript, Flutter or any other
//! application layer (AGENTS.md section 59.5). A key therefore lives inside
//! this module and is addressed by an opaque integer handle. The only way to
//! obtain the secret seed is [`export_seed`], which exists for the secure
//! storage adapter alone: the caller must pass the bytes straight into
//! protected storage and wipe its buffer immediately.
//!
//! # Handle rules
//!
//! * A handle is a positive integer that is never reused, so a released handle
//!   can never address a later key.
//! * An unknown or already released handle returns [`Error::InvalidHandle`]
//!   instead of dereferencing anything.
//! * Signing and public key export take a read lock, so several callers may
//!   use one handle concurrently.
//! * Releasing a handle takes the write lock, zeroizes the key and removes it.
//!   The host must not release a handle while another call is using it; the
//!   registry cannot detect that race, and the caller owns the ordering.
//!
//! # Randomness
//!
//! Key generation uses [`crate::rng`], which is the operating system CSPRNG on
//! native targets and the host import on `wasm32-unknown-unknown`. Neither path
//! ever falls back to a weaker source.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{OnceLock, RwLock};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use zeroize::Zeroize;

use crate::error::Error;
use crate::rng;

/// Length of an Ed25519 secret seed in bytes.
pub const ED25519_SEED_LEN: usize = 32;
/// Length of an Ed25519 public key in bytes.
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;
/// Length of an Ed25519 signature in bytes.
pub const ED25519_SIGNATURE_LEN: usize = 64;

struct Registry {
    next: AtomicU64,
    keys: RwLock<HashMap<u64, SigningKey>>,
}

fn registry() -> &'static Registry {
    static REGISTRY: OnceLock<Registry> = OnceLock::new();
    REGISTRY.get_or_init(|| Registry {
        // Handles start at 1 so that 0 can be used as an "unset" value by a
        // host that prefers to initialise its fields to zero.
        next: AtomicU64::new(1),
        keys: RwLock::new(HashMap::new()),
    })
}

fn insert(key: SigningKey) -> Result<u64, Error> {
    let handle = registry().next.fetch_add(1, Ordering::Relaxed);
    let mut keys = registry()
        .keys
        .write()
        .map_err(|_| Error::RegistryPoisoned)?;
    keys.insert(handle, key);
    Ok(handle)
}

/// Generates a new key from the crate randomness source.
pub fn generate() -> Result<u64, Error> {
    let mut seed = [0u8; ED25519_SEED_LEN];
    rng::fill(&mut seed)?;
    let key = SigningKey::from_bytes(&seed);
    seed.zeroize();
    insert(key)
}

/// Restores a key from a secret seed.
///
/// The seed is the 32 byte value produced by [`export_seed`]. It is copied
/// into the key and is not retained by this module.
pub fn from_seed(seed: &[u8]) -> Result<u64, Error> {
    if seed.len() != ED25519_SEED_LEN {
        return Err(Error::InvalidSeedLen(seed.len()));
    }
    let mut bytes = [0u8; ED25519_SEED_LEN];
    bytes.copy_from_slice(seed);
    let key = SigningKey::from_bytes(&bytes);
    bytes.zeroize();
    insert(key)
}

/// Writes the public key of `handle` into `out` and returns its length.
pub fn public_key(handle: u64, out: &mut [u8]) -> Result<usize, Error> {
    if out.len() < ED25519_PUBLIC_KEY_LEN {
        return Err(Error::BufferTooSmall);
    }
    let keys = registry()
        .keys
        .read()
        .map_err(|_| Error::RegistryPoisoned)?;
    let key = keys.get(&handle).ok_or(Error::InvalidHandle)?;
    out[..ED25519_PUBLIC_KEY_LEN].copy_from_slice(key.verifying_key().as_bytes());
    Ok(ED25519_PUBLIC_KEY_LEN)
}

/// Signs `message` with `handle` and writes the signature into `out`.
pub fn sign(handle: u64, message: &[u8], out: &mut [u8]) -> Result<usize, Error> {
    if out.len() < ED25519_SIGNATURE_LEN {
        return Err(Error::BufferTooSmall);
    }
    let keys = registry()
        .keys
        .read()
        .map_err(|_| Error::RegistryPoisoned)?;
    let key = keys.get(&handle).ok_or(Error::InvalidHandle)?;
    let signature = key.sign(message);
    out[..ED25519_SIGNATURE_LEN].copy_from_slice(&signature.to_bytes());
    Ok(ED25519_SIGNATURE_LEN)
}

/// Writes the secret seed of `handle` into `out` and returns its length.
///
/// This exists only for the secure storage adapter. The caller must place the
/// bytes into protected storage and wipe the buffer immediately; no application
/// layer may keep them.
pub fn export_seed(handle: u64, out: &mut [u8]) -> Result<usize, Error> {
    if out.len() < ED25519_SEED_LEN {
        return Err(Error::BufferTooSmall);
    }
    let keys = registry()
        .keys
        .read()
        .map_err(|_| Error::RegistryPoisoned)?;
    let key = keys.get(&handle).ok_or(Error::InvalidHandle)?;
    let mut seed = key.to_bytes();
    out[..ED25519_SEED_LEN].copy_from_slice(&seed);
    seed.zeroize();
    Ok(ED25519_SEED_LEN)
}

/// Releases `handle` and zeroizes the key.
///
/// Releasing an unknown or already released handle returns
/// [`Error::InvalidHandle`]; it never touches memory.
pub fn release(handle: u64) -> Result<(), Error> {
    let mut keys = registry()
        .keys
        .write()
        .map_err(|_| Error::RegistryPoisoned)?;
    // Dropping a SigningKey zeroizes its secret: ed25519-dalek implements
    // Drop for SigningKey when its zeroize feature is enabled, and this crate
    // enables that feature (see Cargo.toml). The removed value is dropped
    // here, while the write lock is still held, so no other caller can observe
    // it and no copy of the secret outlives the release.
    let key = keys.remove(&handle).ok_or(Error::InvalidHandle)?;
    drop(key);
    Ok(())
}

/// Verifies a signature with `verify_strict`.
///
/// A malformed public key, a malformed signature and a signature that does not
/// verify are all refused; the reason is never reported, because distinguishing
/// them would tell a forger how far it got.
pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), Error> {
    if public_key.len() != ED25519_PUBLIC_KEY_LEN {
        return Err(Error::InvalidPublicKeyLen(public_key.len()));
    }
    if signature.len() != ED25519_SIGNATURE_LEN {
        return Err(Error::InvalidSignatureLen(signature.len()));
    }
    let mut key_bytes = [0u8; ED25519_PUBLIC_KEY_LEN];
    key_bytes.copy_from_slice(public_key);
    let verifying = VerifyingKey::from_bytes(&key_bytes).map_err(|_| Error::SignatureInvalid)?;
    let mut sig_bytes = [0u8; ED25519_SIGNATURE_LEN];
    sig_bytes.copy_from_slice(signature);
    let sig = Signature::from_bytes(&sig_bytes);
    verifying
        .verify_strict(message, &sig)
        .map_err(|_| Error::SignatureInvalid)
}

/// Overwrites a buffer with zeros.
pub fn wipe(buf: &mut [u8]) {
    buf.zeroize();
}
