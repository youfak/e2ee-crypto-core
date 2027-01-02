//! Handle registry and boundary limits for the MLS (RFC 9420) C ABI (native
//! only).
//!
//! An MLS device lives behind an opaque integer handle that is never reused, so
//! a released handle can only produce [`Error::InvalidHandle`] and never a
//! dangling pointer. Every operation that mutates protocol state takes the
//! device's `Mutex`, so one device serialises its own group operations while
//! separate devices proceed independently.
//!
//! This module implements no cryptography. It validates lengths, owns the
//! registry and delegates every protocol operation to [`crate::mls`], which
//! in turn delegates to OpenMLS.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock, RwLock};

use crate::error::Error;
use crate::mls::{MlsDevice, MlsError, MlsKeyPackage, MlsReceived};

/// Maximum accepted application plaintext length (1 MiB).
///
/// A plaintext above this limit is rejected before any state is touched.
pub(crate) const MLS_MAX_PLAINTEXT_LEN: usize = 1024 * 1024;
/// Capacity a caller must provide for a control message output (4 MiB).
///
/// Operations whose result cannot be retried require this capacity up front,
/// so a capacity failure never consumes protocol state.
pub(crate) const MLS_MAX_CONTROL_LEN: usize = 4 * 1024 * 1024;
/// Maximum accepted group id length.
pub(crate) const MLS_MAX_GROUP_ID_LEN: usize = 1024;
/// Maximum accepted device identity length.
pub(crate) const MLS_MAX_IDENTITY_LEN: usize = 1024;

/// What an incoming MLS message turned out to be.
pub(crate) enum Received {
    /// A decrypted application message.
    Application(Vec<u8>),
    /// A Commit was verified, applied and merged into the local group state.
    Commit {
        /// Group epoch after applying the commit.
        epoch: u64,
    },
}

struct Registry {
    next: AtomicU64,
    devices: RwLock<HashMap<u64, Mutex<MlsDevice>>>,
}

fn registry() -> &'static Registry {
    static REGISTRY: OnceLock<Registry> = OnceLock::new();
    REGISTRY.get_or_init(|| Registry {
        // Handles start at 1 so that 0 can be used as an "unset" value.
        next: AtomicU64::new(1),
        devices: RwLock::new(HashMap::new()),
    })
}

fn insert(device: MlsDevice) -> Result<u64, Error> {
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
    F: FnOnce(&mut MlsDevice) -> Result<T, Error>,
{
    let devices = registry()
        .devices
        .read()
        .map_err(|_| Error::RegistryPoisoned)?;
    let device = devices.get(&handle).ok_or(Error::InvalidHandle)?;
    let mut device = device.lock().map_err(|_| Error::RegistryPoisoned)?;
    f(&mut device)
}

/// Maps a coarse [`MlsError`] to the C ABI error type.
///
/// No arm carries detail beyond the variant itself, so a status code never
/// leaks key material, plaintext, ciphertext or protocol internals.
pub(crate) fn map_mls_error(err: MlsError) -> Error {
    match err {
        MlsError::InvalidIdentity => Error::MlsInvalidIdentity,
        MlsError::InvalidGroupId => Error::MlsInvalidGroupId,
        MlsError::GroupNotFound => Error::MlsGroupNotFound,
        MlsError::GroupAlreadyExists => Error::MlsGroupExists,
        MlsError::InvalidWelcome => Error::MlsInvalidWelcome,
        MlsError::MemberNotFound => Error::MlsMemberNotFound,
        MlsError::MalformedMessage => Error::MlsInvalidMessage,
        MlsError::MessageRejected => Error::MlsMessageRejected,
        MlsError::UnsupportedMessage => Error::MlsUnsupportedMessage,
        MlsError::ProtocolFailure => Error::MlsProtocolFailure,
        MlsError::InvalidState => Error::MlsInvalidState,
    }
}

fn check_group_id(group_id: &[u8]) -> Result<(), Error> {
    if group_id.is_empty() || group_id.len() > MLS_MAX_GROUP_ID_LEN {
        return Err(Error::MlsInvalidGroupId);
    }
    Ok(())
}

/// Creates a device with a fresh MLS signature key.
pub(crate) fn create(identity: &[u8]) -> Result<u64, Error> {
    if identity.is_empty() || identity.len() > MLS_MAX_IDENTITY_LEN {
        return Err(Error::MlsInvalidIdentity);
    }
    insert(MlsDevice::new(identity).map_err(map_mls_error)?)
}

/// Creates a device from a snapshot produced by [`export_state`].
pub(crate) fn create_from_state(state: &[u8]) -> Result<u64, Error> {
    insert(MlsDevice::from_snapshot(state).map_err(map_mls_error)?)
}

/// Releases a device handle.
pub(crate) fn release(handle: u64) -> Result<(), Error> {
    let mut devices = registry()
        .devices
        .write()
        .map_err(|_| Error::RegistryPoisoned)?;
    devices
        .remove(&handle)
        .map(|_| ())
        .ok_or(Error::InvalidHandle)
}

/// Encodes the whole device state.
pub(crate) fn export_state(handle: u64) -> Result<Vec<u8>, Error> {
    with_device(handle, |device| device.snapshot().map_err(map_mls_error))
}

/// Writes the MLS signature public key of the device.
pub(crate) fn signature_public_key(handle: u64) -> Result<Vec<u8>, Error> {
    with_device(handle, |device| Ok(device.signature_public_key().to_vec()))
}

/// Generates a fresh KeyPackage.
pub(crate) fn key_package_generate(handle: u64) -> Result<Vec<u8>, Error> {
    with_device(handle, |device| {
        device
            .generate_key_package()
            .map_err(map_mls_error)?
            .to_bytes()
            .map_err(map_mls_error)
    })
}

/// Reads the identity and signature key an unvalidated KeyPackage claims.
pub(crate) fn key_package_identity(key_package: &[u8]) -> Result<(Vec<u8>, Vec<u8>), Error> {
    MlsKeyPackage::unverified_identity(key_package).map_err(map_mls_error)
}

/// Creates a group with this device as the only member.
pub(crate) fn group_create(handle: u64, group_id: &[u8]) -> Result<(), Error> {
    check_group_id(group_id)?;
    with_device(handle, |device| {
        device.create_group(group_id).map_err(map_mls_error)
    })
}

/// Joins a group from a Welcome; returns the group id it carries.
pub(crate) fn group_join(handle: u64, welcome: &[u8]) -> Result<Vec<u8>, Error> {
    with_device(handle, |device| {
        let group_id = device.join_group(welcome).map_err(map_mls_error)?;
        check_group_id(&group_id)?;
        Ok(group_id)
    })
}

/// Adds a member from its KeyPackage; returns `(commit, welcome)`.
pub(crate) fn add_member(
    handle: u64,
    group_id: &[u8],
    key_package: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), Error> {
    check_group_id(group_id)?;
    with_device(handle, |device| {
        let key_package = device
            .key_package_from_bytes(key_package)
            .map_err(map_mls_error)?;
        let (commit, welcome) = device
            .add_member(group_id, &key_package)
            .map_err(map_mls_error)?
            .into_parts();
        if commit.len() > MLS_MAX_CONTROL_LEN || welcome.len() > MLS_MAX_CONTROL_LEN {
            return Err(Error::MlsLimitExceeded);
        }
        Ok((commit, welcome))
    })
}

/// Removes the member with the given identity; returns the Commit.
pub(crate) fn remove_member(
    handle: u64,
    group_id: &[u8],
    identity: &[u8],
) -> Result<Vec<u8>, Error> {
    check_group_id(group_id)?;
    if identity.is_empty() || identity.len() > MLS_MAX_IDENTITY_LEN {
        return Err(Error::MlsInvalidIdentity);
    }
    with_device(handle, |device| {
        let commit = device
            .remove_member(group_id, identity)
            .map_err(map_mls_error)?;
        if commit.len() > MLS_MAX_CONTROL_LEN {
            return Err(Error::MlsLimitExceeded);
        }
        Ok(commit)
    })
}

/// Encrypts an application message in the group's current epoch.
pub(crate) fn seal(handle: u64, group_id: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, Error> {
    check_group_id(group_id)?;
    with_device(handle, |device| {
        device.seal(group_id, plaintext).map_err(map_mls_error)
    })
}

/// Verifies and processes an incoming MLS message.
pub(crate) fn receive(handle: u64, group_id: &[u8], message: &[u8]) -> Result<Received, Error> {
    check_group_id(group_id)?;
    with_device(handle, |device| {
        match device.receive(group_id, message).map_err(map_mls_error)? {
            MlsReceived::Application(bytes) => {
                if bytes.len() > MLS_MAX_PLAINTEXT_LEN {
                    return Err(Error::MlsLimitExceeded);
                }
                Ok(Received::Application(bytes))
            }
            MlsReceived::CommitApplied { epoch } => Ok(Received::Commit { epoch }),
        }
    })
}

/// Current epoch of the local group state.
pub(crate) fn epoch(handle: u64, group_id: &[u8]) -> Result<u64, Error> {
    check_group_id(group_id)?;
    with_device(handle, |device| {
        device.epoch(group_id).map_err(map_mls_error)
    })
}

/// Number of members currently in the group.
pub(crate) fn member_count(handle: u64, group_id: &[u8]) -> Result<usize, Error> {
    check_group_id(group_id)?;
    with_device(handle, |device| {
        device.member_count(group_id).map_err(map_mls_error)
    })
}

/// Credential identities of the members currently in the group, encoded.
///
/// Encoding: a big-endian `u32` count, then for every identity a big-endian
/// `u32` length followed by that many bytes. The identities are sorted, so
/// two devices that hold the same group read the same bytes. The result is
/// membership metadata every member already sees; it carries no key material.
pub(crate) fn member_identities(handle: u64, group_id: &[u8]) -> Result<Vec<u8>, Error> {
    check_group_id(group_id)?;
    with_device(handle, |device| {
        let identities = device.member_identities(group_id).map_err(map_mls_error)?;
        let count = u32::try_from(identities.len()).map_err(|_| Error::MlsLimitExceeded)?;
        let mut out = Vec::with_capacity(4 + identities.len() * 8);
        out.extend_from_slice(&count.to_be_bytes());
        for identity in identities {
            // An identity this build could not have accepted is never handed
            // out, so a caller can rely on the documented bound.
            if identity.is_empty() || identity.len() > MLS_MAX_IDENTITY_LEN {
                return Err(Error::MlsInvalidIdentity);
            }
            out.extend_from_slice(&(identity.len() as u32).to_be_bytes());
            out.extend_from_slice(&identity);
        }
        Ok(out)
    })
}

/// Group ids this device currently holds state for, encoded.
///
/// Encoding: a big-endian `u32` count, then for every group id a big-endian
/// `u32` length followed by that many bytes. The ids are sorted, so two
/// devices that hold the same groups read the same bytes. The result carries
/// no key material and no group secret.
pub(crate) fn group_ids(handle: u64) -> Result<Vec<u8>, Error> {
    with_device(handle, |device| {
        let ids = device.group_ids();
        let count = u32::try_from(ids.len()).map_err(|_| Error::MlsLimitExceeded)?;
        let mut out = Vec::with_capacity(4 + ids.len() * 8);
        out.extend_from_slice(&count.to_be_bytes());
        for id in ids {
            // A group id this build could not have accepted is never handed
            // out, so a caller can rely on the documented bound.
            if id.is_empty() || id.len() > MLS_MAX_GROUP_ID_LEN {
                return Err(Error::MlsInvalidGroupId);
            }
            out.extend_from_slice(&(id.len() as u32).to_be_bytes());
            out.extend_from_slice(&id);
        }
        Ok(out)
    })
}
