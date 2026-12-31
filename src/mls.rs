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
//! * In-memory only: nothing is persisted, reloaded or crash-recovered.
//! * Native targets only (`#[cfg(not(target_arch = "wasm32"))]`). No wasm32 MLS
//!   path is provided or verified.
//! * No C ABI export, no Go binding, no `MLSProvider` integration and no
//!   OpenIM group mapping. Group IDs and identities are opaque caller bytes.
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
use std::collections::BTreeMap;

use openmls::{
    credentials::{BasicCredential, CredentialWithKey},
    framing::{MlsMessageBodyIn, MlsMessageIn, ProcessedMessageContent, ProtocolMessage},
    group::{GroupId, MlsGroup, MlsGroupJoinConfig, StagedWelcome},
    key_packages::KeyPackage,
    prelude::{Ciphersuite, LeafNodeParameters, OpenMlsProvider, SignatureScheme},
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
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
        })
    }
}

impl std::error::Error for MlsError {}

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
    provider: OpenMlsRustCrypto,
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
        let provider = OpenMlsRustCrypto::default();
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
