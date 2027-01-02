//! In-memory MLS (RFC 9420) group core (native only).
//!
//! This module is a behavioural slice over the pinned OpenMLS 0.10.0
//! implementation. Every MLS operation (KeyPackage generation, TreeKEM group
//! state, HPKE, AEAD, key schedule, signatures and randomness) is delegated to
//! OpenMLS and its RustCrypto provider; no MLS, tree or cryptographic algorithm
//! is implemented here.
//!
//! # Scope and limits of this slice
//!
//! * Device state can be exported as an opaque, versioned snapshot and
//!   restored from it ([`MlsDevice::snapshot`] / [`MlsDevice::from_snapshot`]).
//!   A snapshot carries no integrity protection of its own: it holds group
//!   secrets and private key material, so the host must store it inside the
//!   encrypted, authenticated state store. Restoring an older snapshot yields
//!   a stale device that can no longer read newer epochs; detecting that
//!   rollback is the host's job, this module only refuses to half-apply a
//!   malformed snapshot.
//! * Native targets only (`#[cfg(not(target_arch = "wasm32"))]`). No wasm32 MLS
//!   path is provided or verified.
//! * The C ABI and the Go binding live outside this module, in
//!   `crate::mls_handle` and `crate::ffi`. There is no `MLSProvider`
//!   integration and no OpenIM group mapping here; group IDs and identities
//!   are opaque caller bytes.
//! * The ciphersuite is fixed to
//!   `MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519`.
//! * No exporter or group secret is exposed. Errors and `Debug` output never
//!   carry plaintext, group secrets, leaf keys or exporter secrets.
//! * Past-epoch message secrets are disabled (`max_past_epochs = 0`) so a
//!   message from an older epoch cannot be decrypted.
//! * There is no fallback path: a failed verification, a wrong group, a wrong
//!   epoch or a malformed message is rejected and never returns plaintext.
//! * This slice is not production security accepted. The third-party audit of
//!   OpenMLS does not cover the crypto or storage provider.

use core::fmt;
use std::collections::{BTreeMap, HashMap};
use std::sync::RwLock;

use openmls::{
    credentials::{BasicCredential, CredentialWithKey},
    framing::{MlsMessageBodyIn, MlsMessageIn, ProcessedMessageContent, ProtocolMessage},
    group::{GroupId, MlsGroup, MlsGroupJoinConfig, StagedWelcome},
    key_packages::{KeyPackage, KeyPackageIn},
    prelude::{Ciphersuite, LeafNodeParameters, OpenMlsProvider, ProtocolVersion, SignatureScheme},
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::{MemoryStorage, RustCrypto};
use tls_codec::{Deserialize, Serialize};

/// The single MLS ciphersuite used by this slice.
///
/// A ciphersuite is a fixed protocol parameter, never negotiated per message
/// and never downgraded.
const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519;

/// Error returned by the in-memory MLS group core.
///
/// Variants are coarse on purpose: they never carry plaintext, ciphertext, key
/// material or openmls internals, and `Display` output is static text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MlsError {
    /// The caller supplied an empty device identity.
    InvalidIdentity,
    /// The caller supplied an empty group id.
    InvalidGroupId,
    /// No local group state exists for the given group id.
    GroupNotFound,
    /// The device already holds state for this group id.
    GroupAlreadyExists,
    /// A Welcome message could not be validated or matched to a KeyPackage.
    InvalidWelcome,
    /// No member with the given identity is in the group.
    MemberNotFound,
    /// Incoming bytes are not a well-formed MLS message.
    MalformedMessage,
    /// A message was rejected: failed authentication, wrong group, wrong
    /// epoch, forged or tampered ciphertext.
    MessageRejected,
    /// The message kind is not handled by this slice.
    UnsupportedMessage,
    /// Any other MLS protocol operation failed, without detail.
    ProtocolFailure,
    /// A persisted device snapshot is malformed, of another version, or does
    /// not contain the state it claims to contain.
    InvalidState,
}

impl fmt::Display for MlsError {
    /// Deliberately never renders plaintext, ciphertext or key material.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            MlsError::InvalidIdentity => "mls device identity must not be empty",
            MlsError::InvalidGroupId => "mls group id must not be empty",
            MlsError::GroupNotFound => "no mls group state for this group id",
            MlsError::GroupAlreadyExists => "mls group state already exists for this group id",
            MlsError::InvalidWelcome => "mls welcome could not be validated",
            MlsError::MemberNotFound => "mls member not found in the group",
            MlsError::MalformedMessage => "malformed mls message",
            MlsError::MessageRejected => "mls message rejected",
            MlsError::UnsupportedMessage => "unsupported mls message kind",
            MlsError::ProtocolFailure => "mls protocol operation failed",
            MlsError::InvalidState => "mls device snapshot is invalid",
        })
    }
}

impl std::error::Error for MlsError {}

/// Versioned snapshot framing.
///
/// The framing is deliberately boring: a magic, a version, length-prefixed
/// fields and a strict "no trailing bytes" rule. It carries no integrity
/// protection of its own — a snapshot holds group secrets and private key
/// material, so the host must store it inside the encrypted, authenticated
/// state store. What this module guarantees is that a malformed, truncated,
/// padded or foreign-version snapshot is rejected instead of being
/// half-applied.
const SNAPSHOT_MAGIC: [u8; 4] = *b"E2ML";
/// Version of the snapshot framing written by [`MlsDevice::snapshot`].
const SNAPSHOT_VERSION: u16 = 1;
/// Upper bound for an accepted snapshot, so a hostile length prefix cannot
/// make the importer allocate an arbitrary amount of memory.
const SNAPSHOT_MAX_LEN: usize = 64 * 1024 * 1024;

/// OpenMLS provider used by this crate.
///
/// The cryptography is OpenMLS' own reviewed `RustCrypto`; the storage is
/// OpenMLS' `MemoryStorage`, whose complete contents this crate exports and
/// restores. `OpenMlsRustCrypto` keeps its storage field private, so a
/// provider of our own is required to make persistence possible at all. No
/// algorithm is implemented here: this type only wires two upstream components
/// together and adds no key derivation, signature or encryption of its own.
pub struct MlsProvider {
    crypto: RustCrypto,
    storage: MemoryStorage,
}

impl Default for MlsProvider {
    fn default() -> Self {
        Self {
            crypto: RustCrypto::default(),
            storage: MemoryStorage::default(),
        }
    }
}

impl OpenMlsProvider for MlsProvider {
    type CryptoProvider = RustCrypto;
    type RandProvider = RustCrypto;
    type StorageProvider = MemoryStorage;

    fn storage(&self) -> &Self::StorageProvider {
        &self.storage
    }

    fn crypto(&self) -> &Self::CryptoProvider {
        &self.crypto
    }

    fn rand(&self) -> &Self::RandProvider {
        &self.crypto
    }
}

/// Appends a length-prefixed field to a snapshot.
fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), MlsError> {
    let len = u32::try_from(bytes.len()).map_err(|_| MlsError::ProtocolFailure)?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

/// Strict reader over a snapshot.
///
/// Every read is bounds-checked against the remaining input before anything is
/// copied, so a declared length can never drive an allocation on its own.
struct SnapshotReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> SnapshotReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], MlsError> {
        let end = self.pos.checked_add(len).ok_or(MlsError::InvalidState)?;
        if end > self.data.len() {
            return Err(MlsError::InvalidState);
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn u16(&mut self) -> Result<u16, MlsError> {
        let bytes = self.take(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn u32(&mut self) -> Result<u32, MlsError> {
        let bytes = self.take(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn bytes(&mut self) -> Result<Vec<u8>, MlsError> {
        let len = self.u32()? as usize;
        Ok(self.take(len)?.to_vec())
    }

    fn finish(self) -> Result<(), MlsError> {
        if self.pos == self.data.len() {
            Ok(())
        } else {
            Err(MlsError::InvalidState)
        }
    }
}
/// Parses one MLS wire message and rejects trailing bytes.
fn deserialize_message(bytes: &[u8]) -> Result<MlsMessageIn, MlsError> {
    let mut slice = bytes;
    let message =
        MlsMessageIn::tls_deserialize(&mut slice).map_err(|_| MlsError::MalformedMessage)?;
    if !slice.is_empty() {
        return Err(MlsError::MalformedMessage);
    }
    Ok(message)
}

/// Group configuration for joining: no past-epoch message secrets and the
/// ratchet tree carried in the Welcome group info extension.
fn join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .max_past_epochs(0)
        .build()
}

/// A validated MLS KeyPackage with its public identity metadata.
pub struct MlsKeyPackage {
    key_package: KeyPackage,
}

impl MlsKeyPackage {
    /// Credential identity bytes carried by this KeyPackage.
    pub fn identity(&self) -> &[u8] {
        self.key_package
            .leaf_node()
            .credential()
            .serialized_content()
    }

    /// MLS signature public key carried by this KeyPackage.
    pub fn signature_public_key(&self) -> &[u8] {
        self.key_package.leaf_node().signature_key().as_slice()
    }

    /// TLS wire encoding of the KeyPackage.
    pub fn to_bytes(&self) -> Result<Vec<u8>, MlsError> {
        self.key_package
            .tls_serialize_detached()
            .map_err(|_| MlsError::ProtocolFailure)
    }
}

impl fmt::Debug for MlsKeyPackage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlsKeyPackage")
            .field("identity_len", &self.identity().len())
            .finish_non_exhaustive()
    }
}

/// Commit and Welcome produced by adding a member.
pub struct MlsAddMember {
    commit: Vec<u8>,
    welcome: Vec<u8>,
}

impl MlsAddMember {
    /// Serialized Commit that existing members must process.
    pub fn commit(&self) -> &[u8] {
        &self.commit
    }

    /// Serialized Welcome that the new member joins from.
    pub fn welcome(&self) -> &[u8] {
        &self.welcome
    }

    /// Consumes the pair and returns `(commit, welcome)`.
    pub fn into_parts(self) -> (Vec<u8>, Vec<u8>) {
        (self.commit, self.welcome)
    }
}

/// Result of processing an incoming MLS message.
pub enum MlsReceived {
    /// A decrypted application message.
    Application(Vec<u8>),
    /// A Commit was verified, applied and merged into the local group state.
    CommitApplied {
        /// Group epoch after applying the commit.
        epoch: u64,
    },
}

impl fmt::Debug for MlsReceived {
    /// Deliberately never renders decrypted plaintext.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MlsReceived::Application(bytes) => f
                .debug_struct("Application")
                .field("plaintext_len", &bytes.len())
                .finish(),
            MlsReceived::CommitApplied { epoch } => f
                .debug_struct("CommitApplied")
                .field("epoch", epoch)
                .finish(),
        }
    }
}

/// An in-memory MLS device identity and the groups it belongs to.
pub struct MlsDevice {
    provider: MlsProvider,
    signer: SignatureKeyPair,
    credential: CredentialWithKey,
    identity: Vec<u8>,
    groups: BTreeMap<Vec<u8>, MlsGroup>,
}

impl MlsDevice {
    /// Creates a new in-memory MLS device with an Ed25519 MLS signature key.
    ///
    /// The signature key pair and all group state live in the device's
    /// in-memory OpenMLS provider. Nothing is persisted.
    pub fn new(identity: &[u8]) -> Result<Self, MlsError> {
        if identity.is_empty() {
            return Err(MlsError::InvalidIdentity);
        }
        let provider = MlsProvider::default();
        let signer = SignatureKeyPair::new(SignatureScheme::ED25519)
            .map_err(|_| MlsError::ProtocolFailure)?;
        signer
            .store(provider.storage())
            .map_err(|_| MlsError::ProtocolFailure)?;
        let credential = CredentialWithKey {
            credential: BasicCredential::new(identity.to_vec()).into(),
            signature_key: signer.public().into(),
        };
        Ok(Self {
            provider,
            signer,
            credential,
            identity: identity.to_vec(),
            groups: BTreeMap::new(),
        })
    }

    /// The device identity bytes.
    pub fn identity(&self) -> &[u8] {
        &self.identity
    }

    /// The MLS signature public key of this device.
    pub fn signature_public_key(&self) -> &[u8] {
        self.signer.public()
    }

    /// Generates a fresh KeyPackage for this device.
    pub fn generate_key_package(&self) -> Result<MlsKeyPackage, MlsError> {
        let bundle = KeyPackage::builder()
            .build(
                CIPHERSUITE,
                &self.provider,
                &self.signer,
                self.credential.clone(),
            )
            .map_err(|_| MlsError::ProtocolFailure)?;
        Ok(MlsKeyPackage {
            key_package: bundle.key_package().clone(),
        })
    }

    /// Creates a group with `group_id`, with this device as the only member.
    pub fn create_group(&mut self, group_id: &[u8]) -> Result<(), MlsError> {
        if group_id.is_empty() {
            return Err(MlsError::InvalidGroupId);
        }
        if self.groups.contains_key(group_id) {
            return Err(MlsError::GroupAlreadyExists);
        }
        let group = MlsGroup::builder()
            .ciphersuite(CIPHERSUITE)
            .with_group_id(GroupId::from_slice(group_id))
            .use_ratchet_tree_extension(true)
            .max_past_epochs(0)
            .build(&self.provider, &self.signer, self.credential.clone())
            .map_err(|_| MlsError::ProtocolFailure)?;
        self.groups.insert(group_id.to_vec(), group);
        Ok(())
    }

    /// Joins a group from a Welcome message; returns the group id it carries.
    ///
    /// The Welcome is validated and matched against a KeyPackage held by this
    /// device; a Welcome for another device is rejected.
    pub fn join_group(&mut self, welcome: &[u8]) -> Result<Vec<u8>, MlsError> {
        let welcome = match deserialize_message(welcome)?.extract() {
            MlsMessageBodyIn::Welcome(welcome) => welcome,
            _ => return Err(MlsError::InvalidWelcome),
        };
        let staged = StagedWelcome::new_from_welcome(&self.provider, &join_config(), welcome, None)
            .map_err(|_| MlsError::InvalidWelcome)?;
        let group = staged
            .into_group(&self.provider)
            .map_err(|_| MlsError::InvalidWelcome)?;
        let group_id = group.group_id().to_vec();
        if self.groups.contains_key(&group_id) {
            return Err(MlsError::GroupAlreadyExists);
        }
        self.groups.insert(group_id.clone(), group);
        Ok(group_id)
    }

    /// Adds a member from its KeyPackage, committing and merging the commit.
    pub fn add_member(
        &mut self,
        group_id: &[u8],
        key_package: &MlsKeyPackage,
    ) -> Result<MlsAddMember, MlsError> {
        let provider = &self.provider;
        let signer = &self.signer;
        let group = self
            .groups
            .get_mut(group_id)
            .ok_or(MlsError::GroupNotFound)?;
        let (commit, welcome, _group_info) = group
            .add_members(
                provider,
                signer,
                std::slice::from_ref(&key_package.key_package),
            )
            .map_err(|_| MlsError::ProtocolFailure)?;
        group
            .merge_pending_commit(provider)
            .map_err(|_| MlsError::ProtocolFailure)?;
        let commit = commit
            .tls_serialize_detached()
            .map_err(|_| MlsError::ProtocolFailure)?;
        let welcome = welcome
            .tls_serialize_detached()
            .map_err(|_| MlsError::ProtocolFailure)?;
        Ok(MlsAddMember { commit, welcome })
    }

    /// Removes the member with `identity`, committing and merging the commit.
    pub fn remove_member(&mut self, group_id: &[u8], identity: &[u8]) -> Result<Vec<u8>, MlsError> {
        let provider = &self.provider;
        let signer = &self.signer;
        let group = self
            .groups
            .get_mut(group_id)
            .ok_or(MlsError::GroupNotFound)?;
        let leaf_index = group
            .members()
            .find(|member| member.credential.serialized_content() == identity)
            .map(|member| member.index)
            .ok_or(MlsError::MemberNotFound)?;
        let (commit, _welcome, _group_info) = group
            .remove_members(provider, signer, &[leaf_index])
            .map_err(|_| MlsError::ProtocolFailure)?;
        group
            .merge_pending_commit(provider)
            .map_err(|_| MlsError::ProtocolFailure)?;
        commit
            .tls_serialize_detached()
            .map_err(|_| MlsError::ProtocolFailure)
    }

    /// Updates the device's own leaf, committing and merging the commit.
    pub fn update(&mut self, group_id: &[u8]) -> Result<Vec<u8>, MlsError> {
        let provider = &self.provider;
        let signer = &self.signer;
        let group = self
            .groups
            .get_mut(group_id)
            .ok_or(MlsError::GroupNotFound)?;
        let bundle = group
            .self_update(provider, signer, LeafNodeParameters::default())
            .map_err(|_| MlsError::ProtocolFailure)?;
        let (commit, _welcome, _group_info) = bundle.into_contents();
        group
            .merge_pending_commit(provider)
            .map_err(|_| MlsError::ProtocolFailure)?;
        commit
            .tls_serialize_detached()
            .map_err(|_| MlsError::ProtocolFailure)
    }

    /// Encrypts an application message in the group's current epoch.
    pub fn seal(&mut self, group_id: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, MlsError> {
        let provider = &self.provider;
        let signer = &self.signer;
        let group = self
            .groups
            .get_mut(group_id)
            .ok_or(MlsError::GroupNotFound)?;
        let message = group
            .create_message(provider, signer, plaintext)
            .map_err(|_| MlsError::ProtocolFailure)?;
        message
            .tls_serialize_detached()
            .map_err(|_| MlsError::ProtocolFailure)
    }

    /// Verifies and processes an incoming MLS message.
    ///
    /// An application message is returned as [`MlsReceived::Application`]; a
    /// valid Commit is merged and reported as [`MlsReceived::CommitApplied`].
    /// Tampered, replayed, wrong-group, wrong-epoch or non-member ciphertext
    /// is rejected with [`MlsError::MessageRejected`] and never yields
    /// plaintext.
    pub fn receive(&mut self, group_id: &[u8], message: &[u8]) -> Result<MlsReceived, MlsError> {
        let protocol_message = match deserialize_message(message)?.extract() {
            MlsMessageBodyIn::PublicMessage(public) => ProtocolMessage::from(public),
            MlsMessageBodyIn::PrivateMessage(private) => ProtocolMessage::from(private),
            _ => return Err(MlsError::UnsupportedMessage),
        };
        let provider = &self.provider;
        let group = self
            .groups
            .get_mut(group_id)
            .ok_or(MlsError::GroupNotFound)?;
        let processed = group
            .process_message(provider, protocol_message)
            .map_err(|_| MlsError::MessageRejected)?;
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(application) => {
                Ok(MlsReceived::Application(application.into_bytes()))
            }
            ProcessedMessageContent::StagedCommitMessage(staged_commit) => {
                group
                    .merge_staged_commit(provider, *staged_commit)
                    .map_err(|_| MlsError::ProtocolFailure)?;
                Ok(MlsReceived::CommitApplied {
                    epoch: group.epoch().as_u64(),
                })
            }
            ProcessedMessageContent::ProposalMessage(_)
            | ProcessedMessageContent::ExternalJoinProposalMessage(_)
            | ProcessedMessageContent::OwnPendingCommit
            | ProcessedMessageContent::OwnPrivateMessage => Err(MlsError::UnsupportedMessage),
        }
    }

    /// Current epoch of the local group state.
    pub fn epoch(&self, group_id: &[u8]) -> Result<u64, MlsError> {
        self.groups
            .get(group_id)
            .map(|group| group.epoch().as_u64())
            .ok_or(MlsError::GroupNotFound)
    }

    /// Number of members currently in the group.
    ///
    /// Read-only membership metadata that is already visible to every group
    /// member. It exposes no key material, group secret or exporter secret.
    pub fn member_count(&self, group_id: &[u8]) -> Result<usize, MlsError> {
        self.groups
            .get(group_id)
            .map(|group| group.members().count())
            .ok_or(MlsError::GroupNotFound)
    }

    /// Credential identities of the members currently in the group, sorted.
    ///
    /// Read-only membership metadata that is already visible to every group
    /// member. It exposes no key material, group secret or exporter secret.
    pub fn member_identities(&self, group_id: &[u8]) -> Result<Vec<Vec<u8>>, MlsError> {
        let group = self.groups.get(group_id).ok_or(MlsError::GroupNotFound)?;
        let mut identities: Vec<Vec<u8>> = group
            .members()
            .map(|member| member.credential.serialized_content().to_vec())
            .collect();
        identities.sort();
        Ok(identities)
    }

    /// Group ids this device currently holds state for, sorted.
    pub fn group_ids(&self) -> Vec<Vec<u8>> {
        self.groups.keys().cloned().collect()
    }

    /// Exports the complete device state as an opaque, versioned snapshot.
    ///
    /// The snapshot contains the device identity, the MLS signature key pair,
    /// every group's state and the private key material needed to join a
    /// Welcome produced from a KeyPackage this device generated earlier. It
    /// contains secrets and must therefore be stored by the host inside the
    /// encrypted, authenticated state store; it never leaves the device in
    /// this form.
    ///
    /// Application plaintext is never part of a snapshot.
    pub fn snapshot(&self) -> Result<Vec<u8>, MlsError> {
        let values = self
            .provider
            .storage()
            .values
            .read()
            .map_err(|_| MlsError::ProtocolFailure)?;
        let mut entries: Vec<(&Vec<u8>, &Vec<u8>)> = values.iter().collect();
        // Deterministic order: an unchanged state must produce an unchanged
        // snapshot, so the host can compare or deduplicate it.
        entries.sort_by(|left, right| left.0.cmp(right.0));

        let mut out = Vec::new();
        out.extend_from_slice(&SNAPSHOT_MAGIC);
        out.extend_from_slice(&SNAPSHOT_VERSION.to_be_bytes());
        put_bytes(&mut out, &self.identity)?;
        put_bytes(&mut out, self.signer.public())?;
        out.extend_from_slice(
            &u32::try_from(self.groups.len())
                .map_err(|_| MlsError::ProtocolFailure)?
                .to_be_bytes(),
        );
        for group_id in self.groups.keys() {
            put_bytes(&mut out, group_id)?;
        }
        out.extend_from_slice(
            &u32::try_from(entries.len())
                .map_err(|_| MlsError::ProtocolFailure)?
                .to_be_bytes(),
        );
        for (key, value) in entries {
            put_bytes(&mut out, key)?;
            put_bytes(&mut out, value)?;
        }
        if out.len() > SNAPSHOT_MAX_LEN {
            return Err(MlsError::ProtocolFailure);
        }
        Ok(out)
    }

    /// Rebuilds a device from a snapshot produced by [`MlsDevice::snapshot`].
    ///
    /// The import is all-or-nothing: a snapshot is rejected as a whole when it
    /// is malformed, truncated, padded, of another version, contains duplicate
    /// fields, does not contain the signature key it names, or lists a group
    /// that either fails to load or does not contain this device as a member.
    /// A partially restored device is never returned.
    pub fn from_snapshot(snapshot: &[u8]) -> Result<Self, MlsError> {
        if snapshot.is_empty() || snapshot.len() > SNAPSHOT_MAX_LEN {
            return Err(MlsError::InvalidState);
        }

        let mut reader = SnapshotReader::new(snapshot);
        if reader.take(SNAPSHOT_MAGIC.len())? != SNAPSHOT_MAGIC {
            return Err(MlsError::InvalidState);
        }
        if reader.u16()? != SNAPSHOT_VERSION {
            return Err(MlsError::InvalidState);
        }

        let identity = reader.bytes()?;
        if identity.is_empty() {
            return Err(MlsError::InvalidState);
        }
        let signature_public_key = reader.bytes()?;
        if signature_public_key.is_empty() {
            return Err(MlsError::InvalidState);
        }

        let group_count = reader.u32()? as usize;
        let mut group_ids: Vec<Vec<u8>> = Vec::new();
        for _ in 0..group_count {
            let group_id = reader.bytes()?;
            if group_id.is_empty() || group_ids.contains(&group_id) {
                return Err(MlsError::InvalidState);
            }
            group_ids.push(group_id);
        }

        let entry_count = reader.u32()? as usize;
        let mut values: HashMap<Vec<u8>, Vec<u8>> = HashMap::new();
        for _ in 0..entry_count {
            let key = reader.bytes()?;
            let value = reader.bytes()?;
            if values.insert(key, value).is_some() {
                return Err(MlsError::InvalidState);
            }
        }
        reader.finish()?;

        let provider = MlsProvider {
            crypto: RustCrypto::default(),
            storage: MemoryStorage {
                values: RwLock::new(values),
            },
        };

        let signer = SignatureKeyPair::read(
            provider.storage(),
            &signature_public_key,
            SignatureScheme::ED25519,
        )
        .ok_or(MlsError::InvalidState)?;
        let credential = CredentialWithKey {
            credential: BasicCredential::new(identity.clone()).into(),
            signature_key: signer.public().into(),
        };

        let mut groups = BTreeMap::new();
        for group_id in group_ids {
            let group = MlsGroup::load(provider.storage(), &GroupId::from_slice(&group_id))
                .map_err(|_| MlsError::InvalidState)?
                .ok_or(MlsError::InvalidState)?;
            // The snapshot must belong to this device: a group whose membership
            // does not contain our own credential is not ours to restore.
            if !group
                .members()
                .any(|member| member.credential.serialized_content() == identity.as_slice())
            {
                return Err(MlsError::InvalidState);
            }
            groups.insert(group_id, group);
        }

        Ok(Self {
            provider,
            signer,
            credential,
            identity,
            groups,
        })
    }
}

impl MlsKeyPackage {
    /// Reads the identity and the signature public key an unvalidated
    /// KeyPackage claims.
    ///
    /// Nothing is verified here: the caller uses this to bind a KeyPackage to
    /// an authenticated directory entry before spending any key material on
    /// it. A malformed or padded encoding is rejected.
    pub fn unverified_identity(bytes: &[u8]) -> Result<(Vec<u8>, Vec<u8>), MlsError> {
        let mut slice = bytes;
        let key_package =
            KeyPackageIn::tls_deserialize(&mut slice).map_err(|_| MlsError::MalformedMessage)?;
        if !slice.is_empty() {
            return Err(MlsError::MalformedMessage);
        }
        let credential = key_package.unverified_credential();
        Ok((
            credential.credential.serialized_content().to_vec(),
            credential.signature_key.as_slice().to_vec(),
        ))
    }
}

impl MlsDevice {
    /// Parses and validates a KeyPackage received from another device.
    ///
    /// Validation verifies the KeyPackage and leaf node signatures, the
    /// protocol version, the lifetime and the ciphersuite support. A KeyPackage
    /// of another ciphersuite is rejected: this core never negotiates one.
    pub fn key_package_from_bytes(&self, bytes: &[u8]) -> Result<MlsKeyPackage, MlsError> {
        let mut slice = bytes;
        let key_package =
            KeyPackageIn::tls_deserialize(&mut slice).map_err(|_| MlsError::MalformedMessage)?;
        if !slice.is_empty() {
            return Err(MlsError::MalformedMessage);
        }
        // OpenMLS verifies the KeyPackage and leaf node signatures, the
        // protocol version, the lifetime and the init/encryption key
        // separation. A failure here is an authentication failure, not a
        // formatting one.
        let key_package = key_package
            .validate(self.provider.crypto(), ProtocolVersion::Mls10)
            .map_err(|_| MlsError::MessageRejected)?;
        if key_package.ciphersuite() != CIPHERSUITE {
            return Err(MlsError::UnsupportedMessage);
        }
        Ok(MlsKeyPackage { key_package })
    }
}

impl fmt::Debug for MlsDevice {
    /// Deliberately never renders key material or group state secrets.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlsDevice")
            .field("identity_len", &self.identity.len())
            .field("group_count", &self.groups.len())
            .finish_non_exhaustive()
    }
}
