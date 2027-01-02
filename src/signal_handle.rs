//! Handle registry and value codecs for the Signal 1:1 C ABI (native only).
//!
//! The C ABI never hands out a [`SignalDevice`] pointer. A device lives behind
//! an opaque integer handle that is never reused, so a released handle can
//! only produce [`Error::InvalidHandle`] and never a dangling pointer.
//!
//! Every operation that mutates protocol state takes the device's `Mutex`, so
//! one device serialises its own ratchet operations while separate devices
//! proceed independently. The registry map itself is guarded by an `RwLock`,
//! following `crate::ed25519`.
//!
//! This module implements no cryptography. It validates inputs, converts the
//! versioned pre-key bundle blob documented in `docs/ffi-contract.md`, and
//! delegates every protocol operation to [`crate::signal`] / libsignal.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use libsignal_protocol::ProtocolAddress;

use crate::error::Error;
use crate::rng;
use crate::signal::{
    protocol_address, ExportedPreKeyBundle, SealedSignalMessage, SignalDevice, SignalError,
    SignalMessageKind,
};

/// Version byte of the pre-key bundle blob encoding.
pub(crate) const BUNDLE_VERSION: u8 = 1;
/// Maximum accepted size of a pre-key bundle blob in bytes (64 KiB).
pub(crate) const BUNDLE_MAX_LEN: usize = 64 * 1024;

const BUNDLE_HEADER_LEN: usize = 1 + 4 + 1 + 4 + 4 + 4;
const BUNDLE_FIELD_LEN_PREFIX: usize = 4;

const REGISTRATION_ID_MASK: u16 = 0x3FFF;
const REGISTRATION_ID_ATTEMPTS: usize = 32;

struct Registry {
    next: AtomicU64,
    devices: RwLock<HashMap<u64, Mutex<SignalDevice>>>,
}

fn registry() -> &'static Registry {
    static REGISTRY: OnceLock<Registry> = OnceLock::new();
    REGISTRY.get_or_init(|| Registry {
        // Handles start at 1 so that 0 can be used as an "unset" value by a
        // host that prefers to initialise its fields to zero.
        next: AtomicU64::new(1),
        devices: RwLock::new(HashMap::new()),
    })
}

fn insert(device: SignalDevice) -> Result<u64, Error> {
    let handle = registry().next.fetch_add(1, Ordering::Relaxed);
    let mut devices = registry()
        .devices
        .write()
        .map_err(|_| Error::RegistryPoisoned)?;
    devices.insert(handle, Mutex::new(device));
    Ok(handle)
}

fn with_device<F, T>(handle: u64, f: F) -> Result<T, Error>
where
    F: FnOnce(&mut SignalDevice) -> Result<T, Error>,
{
    let devices = registry()
        .devices
        .read()
        .map_err(|_| Error::RegistryPoisoned)?;
    let device = devices.get(&handle).ok_or(Error::InvalidHandle)?;
    let mut device = device.lock().map_err(|_| Error::RegistryPoisoned)?;
    f(&mut device)
}

/// Maps a coarse [`SignalError`] to the C ABI error type.
///
/// No arm carries detail beyond the variant itself, so a status code never
/// leaks key material, plaintext, ciphertext or protocol internals.
pub(crate) fn map_signal_error(err: SignalError) -> Error {
    match err {
        SignalError::InvalidDeviceId => Error::SignalInvalidAddress,
        SignalError::InvalidTimestamp => Error::SignalInvalidTimestamp,
        SignalError::InvalidIdentityKey
        | SignalError::InvalidPreKeyBundle
        | SignalError::SignatureInvalid => Error::SignalInvalidBundle,
        SignalError::UntrustedIdentity => Error::SignalUntrustedIdentity,
        SignalError::SessionNotFound => Error::SignalSessionNotFound,
        SignalError::InvalidMessage => Error::SignalInvalidMessage,
        SignalError::DecryptionFailed => Error::SignalDecryptionFailed,
        SignalError::ProtocolFailure => Error::SignalProtocolFailure,
        SignalError::InvalidState => Error::SignalInvalidState,
    }
}

/// Generates a fresh local registration id from [`crate::rng`].
///
/// libsignal's `InMemSignalProtocolStore::new` accepts any `u32` and offers no
/// registration-id generator, so the range is taken from libsignal's own
/// statement that valid registration IDs fit in 14 bits
/// (`sealed_sender.rs`: `VALID_REGISTRATION_ID_MASK = 0x3FFF`). Zero is
/// rejected so a device never advertises an unset-looking id. Two bytes are
/// sampled per attempt and masked to 14 bits; a zero candidate is retried with
/// a bounded number of attempts, after which the CSPRNG failure is reported.
fn generate_registration_id() -> Result<u32, Error> {
    let mut sampled = [0u8; 2];
    for _ in 0..REGISTRATION_ID_ATTEMPTS {
        rng::fill(&mut sampled)?;
        let candidate = u16::from_le_bytes(sampled) & REGISTRATION_ID_MASK;
        if candidate != 0 {
            return Ok(u32::from(candidate));
        }
    }
    Err(Error::RngFailure)
}

fn system_time_from_ms(now_ms: i64) -> Result<SystemTime, Error> {
    if now_ms < 0 {
        return Err(Error::SignalInvalidTimestamp);
    }
    let millis = u64::try_from(now_ms).map_err(|_| Error::SignalInvalidTimestamp)?;
    UNIX_EPOCH
        .checked_add(Duration::from_millis(millis))
        .ok_or(Error::SignalInvalidTimestamp)
}

fn remote_address(account: &str, device_id: u32) -> Result<ProtocolAddress, Error> {
    if account.is_empty() {
        return Err(Error::SignalInvalidAddress);
    }
    protocol_address(account, device_id).map_err(map_signal_error)
}

/// Creates a device with a fresh identity and a library-generated registration
/// id, registers it and returns its handle.
pub(crate) fn create(account: &str, device_id: u32) -> Result<u64, Error> {
    if account.is_empty() {
        return Err(Error::SignalInvalidAddress);
    }
    if !(1..=127).contains(&device_id) {
        return Err(Error::SignalInvalidAddress);
    }
    let registration_id = generate_registration_id()?;
    let device =
        SignalDevice::new(account, device_id, registration_id).map_err(map_signal_error)?;
    insert(device)
}

/// Recreates a device from a state blob produced by [`export_state`].
///
/// The blob carries the identity key pair, the registration id, every session,
/// every pre-key record, the identities of the peers and the Kyber base-key
/// replay gate. A blob bound to another account or device, of another version,
/// truncated or carrying trailing bytes is refused.
pub(crate) fn create_from_state(
    account: &str,
    device_id: u32,
    state: &[u8],
) -> Result<u64, Error> {
    if account.is_empty() {
        return Err(Error::SignalInvalidAddress);
    }
    if !(1..=127).contains(&device_id) {
        return Err(Error::SignalInvalidAddress);
    }
    let device = SignalDevice::from_state(account, device_id, state).map_err(map_signal_error)?;
    insert(device)
}

/// Encodes the whole protocol state of `handle` into one blob.
///
/// The result contains the identity private key, every session secret and
/// every pre-key private record. The caller must place it in protected
/// storage, must never log it and must never send it anywhere.
pub(crate) fn export_state(handle: u64) -> Result<Vec<u8>, Error> {
    with_device(handle, |device| device.export_state().map_err(map_signal_error))
}

/// Releases a device handle. The device and its in-memory stores are dropped
/// while the registry write lock is still held.
pub(crate) fn release(handle: u64) -> Result<(), Error> {
    let mut devices = registry()
        .devices
        .write()
        .map_err(|_| Error::RegistryPoisoned)?;
    let device = devices.remove(&handle).ok_or(Error::InvalidHandle)?;
    drop(device);
    Ok(())
}

/// Returns the serialized public Signal identity key of `handle`.
pub(crate) fn identity_public_key(handle: u64) -> Result<Vec<u8>, Error> {
    with_device(handle, |device| {
        device.identity_public_key().map_err(map_signal_error)
    })
}

/// Generates pre-keys, stores the private records and encodes the public bundle.
pub(crate) fn generate_pre_key_bundle(
    handle: u64,
    now_ms: i64,
    pre_key_id: u32,
    signed_pre_key_id: u32,
    kyber_pre_key_id: u32,
) -> Result<Vec<u8>, Error> {
    with_device(handle, |device| {
        let now = system_time_from_ms(now_ms)?;
        let bundle = device
            .generate_pre_key_bundle(now, pre_key_id, signed_pre_key_id, kyber_pre_key_id)
            .map_err(map_signal_error)?;
        encode_bundle(&bundle)
    })
}

pub(crate) fn initiate_session(
    handle: u64,
    remote_account: &str,
    remote_device_id: u32,
    bundle_bytes: &[u8],
    now_ms: i64,
) -> Result<(), Error> {
    with_device(handle, |device| {
        let remote = remote_address(remote_account, remote_device_id)?;
        let now = system_time_from_ms(now_ms)?;
        let bundle = decode_bundle(bundle_bytes)?;
        device
            .initiate_session(&remote, &bundle, now)
            .map_err(map_signal_error)
    })
}

/// Reports whether a session with the remote address already exists.
///
/// The call reads session state only: it never initiates a session, never
/// archives an existing one and never advances a ratchet.
pub(crate) fn session_exists(
    handle: u64,
    remote_account: &str,
    remote_device_id: u32,
) -> Result<bool, Error> {
    with_device(handle, |device| {
        let remote = remote_address(remote_account, remote_device_id)?;
        device.has_session(&remote).map_err(map_signal_error)
    })
}

/// Returns the identity public key and the device id carried by a bundle blob.
///
/// The blob is decoded and validated exactly as it is for session initiation,
/// so a caller can bind the bundled identity to the identity an authenticated
/// directory entry published before spending any key material.
pub(crate) fn bundle_identity(bundle_bytes: &[u8]) -> Result<(Vec<u8>, u8), Error> {
    let bundle = decode_bundle(bundle_bytes)?;
    Ok((bundle.identity_key, bundle.device_id))
}

pub(crate) fn seal(
    handle: u64,
    remote_account: &str,
    remote_device_id: u32,
    plaintext: &[u8],
    now_ms: i64,
) -> Result<SealedSignalMessage, Error> {
    with_device(handle, |device| {
        let remote = remote_address(remote_account, remote_device_id)?;
        let now = system_time_from_ms(now_ms)?;
        device
            .seal(&remote, plaintext, now)
            .map_err(map_signal_error)
    })
}

pub(crate) fn open(
    handle: u64,
    remote_account: &str,
    remote_device_id: u32,
    kind: u8,
    ciphertext: &[u8],
) -> Result<Vec<u8>, Error> {
    with_device(handle, |device| {
        let message_kind = match kind {
            1 => SignalMessageKind::PreKey,
            2 => SignalMessageKind::Whisper,
            _ => return Err(Error::SignalInvalidMessage),
        };
        let remote = remote_address(remote_account, remote_device_id)?;
        let sealed = SealedSignalMessage::from_parts(message_kind, ciphertext.to_vec());
        device.open(&remote, &sealed).map_err(map_signal_error)
    })
}

/// Encodes a bundle into the versioned little-endian blob of `docs/ffi-contract.md`.
pub(crate) fn encode_bundle(bundle: &ExportedPreKeyBundle) -> Result<Vec<u8>, Error> {
    let fields: [&[u8]; 6] = [
        &bundle.identity_key,
        &bundle.pre_key_public,
        &bundle.signed_pre_key_public,
        &bundle.signed_pre_key_signature,
        &bundle.kyber_pre_key_public,
        &bundle.kyber_pre_key_signature,
    ];
    let mut total = BUNDLE_HEADER_LEN;
    for field in fields {
        if u32::try_from(field.len()).is_err() {
            return Err(Error::LengthOverflow);
        }
        total = total
            .checked_add(BUNDLE_FIELD_LEN_PREFIX)
            .and_then(|value| value.checked_add(field.len()))
            .ok_or(Error::LengthOverflow)?;
    }
    if total > BUNDLE_MAX_LEN {
        return Err(Error::SignalInvalidBundle);
    }

    let mut out = Vec::with_capacity(total);
    out.push(BUNDLE_VERSION);
    out.extend_from_slice(&bundle.registration_id.to_le_bytes());
    out.push(bundle.device_id);
    out.extend_from_slice(&bundle.pre_key_id.to_le_bytes());
    out.extend_from_slice(&bundle.signed_pre_key_id.to_le_bytes());
    out.extend_from_slice(&bundle.kyber_pre_key_id.to_le_bytes());
    for field in fields {
        let len = u32::try_from(field.len()).map_err(|_| Error::LengthOverflow)?;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(field);
    }
    Ok(out)
}

/// Decodes and strictly validates a bundle blob.
///
/// Rejects a wrong version, any length that runs past the input, inputs over
/// [`BUNDLE_MAX_LEN`], a device id outside `1..=127`, and any trailing byte.
pub(crate) fn decode_bundle(bytes: &[u8]) -> Result<ExportedPreKeyBundle, Error> {
    if bytes.len() > BUNDLE_MAX_LEN {
        return Err(Error::SignalInvalidBundle);
    }
    let mut reader = Reader::new(bytes);
    if reader.read_u8()? != BUNDLE_VERSION {
        return Err(Error::SignalInvalidBundle);
    }
    let registration_id = reader.read_u32()?;
    let device_id = reader.read_u8()?;
    let pre_key_id = reader.read_u32()?;
    let signed_pre_key_id = reader.read_u32()?;
    let kyber_pre_key_id = reader.read_u32()?;
    if device_id == 0 || device_id > 127 {
        return Err(Error::SignalInvalidBundle);
    }
    let identity_key = reader.read_field()?;
    let pre_key_public = reader.read_field()?;
    let signed_pre_key_public = reader.read_field()?;
    let signed_pre_key_signature = reader.read_field()?;
    let kyber_pre_key_public = reader.read_field()?;
    let kyber_pre_key_signature = reader.read_field()?;
    if !reader.is_finished() {
        return Err(Error::SignalInvalidBundle);
    }
    Ok(ExportedPreKeyBundle {
        registration_id,
        device_id,
        identity_key,
        pre_key_id,
        pre_key_public,
        signed_pre_key_id,
        signed_pre_key_public,
        signed_pre_key_signature,
        kyber_pre_key_id,
        kyber_pre_key_public,
        kyber_pre_key_signature,
    })
}

struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], Error> {
        let remaining = self.bytes.len().saturating_sub(self.offset);
        if len > remaining {
            return Err(Error::SignalInvalidBundle);
        }
        let start = self.offset;
        let end = start + len;
        self.offset = end;
        Ok(&self.bytes[start..end])
    }

    fn read_u8(&mut self) -> Result<u8, Error> {
        match self.take(1)? {
            [byte] => Ok(*byte),
            _ => Err(Error::SignalInvalidBundle),
        }
    }

    fn read_u32(&mut self) -> Result<u32, Error> {
        let bytes = self.take(4)?;
        let array: [u8; 4] = bytes.try_into().map_err(|_| Error::SignalInvalidBundle)?;
        Ok(u32::from_le_bytes(array))
    }

    fn read_field(&mut self) -> Result<Vec<u8>, Error> {
        let len = usize::try_from(self.read_u32()?).map_err(|_| Error::SignalInvalidBundle)?;
        Ok(self.take(len)?.to_vec())
    }

    fn is_finished(&self) -> bool {
        self.offset == self.bytes.len()
    }
}
