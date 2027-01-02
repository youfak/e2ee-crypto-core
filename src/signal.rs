//! Signal Protocol 1:1 sessions (native only).
//!
//! Every key agreement, ratchet, encryption and signing operation is delegated
//! to the official `libsignal-protocol` crate, pinned to git rev
//! `8e12b1526f34313ca1d5a59dcea355e47caecde8` (see `Cargo.toml` and
//! `UPSTREAM_LIBSIGNAL.md`). This module implements no DH, KDF, HPKE, AEAD,
//! ratchet or random generation of its own; it is an adapter over libsignal's
//! public API and the crate's own randomness source ([`crate::rng`]).
//!
//! # Protocol variant used
//!
//! * Initial key agreement: **PQXDH** with Kyber1024. The pinned libsignal
//!   rejects the legacy non-PQ X3DH handshake outright (`session.rs`:
//!   "X3DH no longer supported"), and
//!   [`PreKeyBundle`](libsignal_protocol::PreKeyBundle) requires a Kyber
//!   pre-key and its signature.
//! * Ratchet: libsignal's `TripleRatchet` (SPQR, Sparse Post-Quantum Ratchet).
//!   `libsignal_protocol::message_encrypt` / `message_decrypt` delegate all
//!   ratchet operations to it; this module neither selects nor configures a
//!   ratchet, and never falls back to plaintext or to another protocol.
//!
//! # Scope and limits of this slice
//!
//! * Stores are libsignal's in-memory reference stores
//!   ([`InMemSignalProtocolStore`](libsignal_protocol::InMemSignalProtocolStore)).
//!   Nothing is persisted, reloaded or crash-recovered here.
//! * Native targets only (`#[cfg(not(target_arch = "wasm32"))]`). A wasm build
//!   of the Signal module has not been produced or verified, and the wasm
//!   build exports no Signal entry points.
//! * On native targets this module is exported through the C ABI in
//!   `src/ffi.rs` (the `e2ee_core_signal_*` functions). ABI version 1 and the
//!   existing error codes are unchanged.
//! * The pinned libsignal revision has no third-party cryptographic audit
//!   evidence for this crate's use; this module is not production security
//!   accepted. See `UPSTREAM_LIBSIGNAL.md`.

use core::fmt;
use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};
use std::time::SystemTime;

use libsignal_protocol::{
    initiate_session, kem, message_decrypt, message_encrypt, CiphertextMessage, DeviceId,
    GenericSignedPreKey, IdentityKey, IdentityKeyPair, IdentityKeyStore, KeyPair, KyberPreKeyId,
    KyberPreKeyRecord, KyberPreKeyStore, PreKeyBundle, PreKeyId, PreKeyRecord, PreKeySignalMessage,
    PreKeyStore, ProtocolAddress, PublicKey, SessionStore, SignalMessage, SignalProtocolError,
    SignedPreKeyId, SignedPreKeyRecord, SignedPreKeyStore, Timestamp,
};

use crate::signal_store::PersistentProtocolStore;
use rand::{CryptoRng, RngCore};

/// Kind of a Signal wire message.
///
/// `PreKey` is the first message of an initiation (it carries the PQXDH
/// handshake material); `Whisper` is a message on an established session. The
/// kind travels alongside the bytes as message metadata, the same way the
/// transport carries a content type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignalMessageKind {
    /// A `PreKeySignalMessage`: initiates (or retransmits) the session.
    PreKey,
    /// A `SignalMessage` on an established session.
    Whisper,
}

/// Error returned by the Signal 1:1 adapter.
///
/// Variants are coarse on purpose. They never carry key material, plaintext or
/// ciphertext, and the `Display` output is static text, so an error can be
/// logged or surfaced without echoing secrets or internals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignalError {
    /// The device id is outside libsignal's valid range `1..=127`.
    InvalidDeviceId,
    /// The timestamp cannot be represented by libsignal (before the epoch).
    InvalidTimestamp,
    /// Identity key bytes are not a serialized libsignal identity key pair.
    InvalidIdentityKey,
    /// Pre-key bundle fields are malformed or missing.
    InvalidPreKeyBundle,
    /// The signed pre-key or Kyber pre-key signature did not verify.
    SignatureInvalid,
    /// The remote identity key does not match the one already recorded.
    UntrustedIdentity,
    /// No session exists for the remote address, or its unacknowledged
    /// initiation is stale.
    SessionNotFound,
    /// A wire message could not be parsed as the declared message kind.
    InvalidMessage,
    /// Decryption failed. No plaintext is ever returned in this case.
    DecryptionFailed,
    /// Any other libsignal protocol failure, without detail.
    ProtocolFailure,
    /// A persisted state blob is malformed, of another version, or bound to
    /// another account or device.
    InvalidState,
}

impl fmt::Display for SignalError {
    /// Deliberately never renders key material, plaintext or ciphertext.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            SignalError::InvalidDeviceId => "signal device id must be in 1..=127",
            SignalError::InvalidTimestamp => "timestamp is outside the representable range",
            SignalError::InvalidIdentityKey => "malformed signal identity key",
            SignalError::InvalidPreKeyBundle => "malformed signal pre key bundle",
            SignalError::SignatureInvalid => "pre key signature verification failed",
            SignalError::UntrustedIdentity => "remote identity is not trusted",
            SignalError::SessionNotFound => "no usable signal session for the remote address",
            SignalError::InvalidMessage => "malformed signal message",
            SignalError::DecryptionFailed => "signal message could not be decrypted",
            SignalError::ProtocolFailure => "signal protocol operation failed",
            SignalError::InvalidState => "malformed or foreign signal state blob",
        })
    }
}

impl std::error::Error for SignalError {}

/// Maps a libsignal error to a coarse, non-leaking variant.
fn map_protocol_error(err: SignalProtocolError) -> SignalError {
    match err {
        SignalProtocolError::SignatureValidationFailed => SignalError::SignatureInvalid,
        SignalProtocolError::UntrustedIdentity(_) => SignalError::UntrustedIdentity,
        SignalProtocolError::SessionNotFound(_) => SignalError::SessionNotFound,
        SignalProtocolError::InvalidMessage(..)
        | SignalProtocolError::InvalidProtobufEncoding
        | SignalProtocolError::CiphertextMessageTooShort(_)
        | SignalProtocolError::UnrecognizedMessageVersion(_)
        | SignalProtocolError::LegacyCiphertextVersion(_)
        | SignalProtocolError::UnrecognizedCiphertextVersion(_)
        | SignalProtocolError::DuplicatedMessage(..)
        | SignalProtocolError::InvalidPreKeyId
        | SignalProtocolError::InvalidSignedPreKeyId
        | SignalProtocolError::InvalidKyberPreKeyId
        | SignalProtocolError::InvalidSessionStructure(_)
        | SignalProtocolError::NoKeyTypeIdentifier
        | SignalProtocolError::BadKeyType(_)
        | SignalProtocolError::BadKeyLength(..)
        | SignalProtocolError::InvalidKeyAgreement
        | SignalProtocolError::BadKEMKeyType(_)
        | SignalProtocolError::WrongKEMKeyType(..)
        | SignalProtocolError::BadKEMKeyLength(..)
        | SignalProtocolError::BadKEMPublicKey(_)
        | SignalProtocolError::BadKEMCiphertextLength(..) => SignalError::InvalidMessage,
        _ => SignalError::ProtocolFailure,
    }
}

/// Maps a decryption failure. Every cryptographic failure collapses to
/// [`SignalError::DecryptionFailed`] so that a caller cannot distinguish MAC
/// failure, replay and bad key material, and never receives plaintext.
fn map_decrypt_error(err: SignalProtocolError) -> SignalError {
    match err {
        SignalProtocolError::UntrustedIdentity(_) => SignalError::UntrustedIdentity,
        SignalProtocolError::SessionNotFound(_) => SignalError::SessionNotFound,
        _ => SignalError::DecryptionFailed,
    }
}

/// Adapts this crate's randomness source ([`crate::rng`]) to the `rand` traits
/// libsignal's API requires.
///
/// `rand`'s `CryptoRng` contract is infallible, so if the CSPRNG reports a
/// failure there is no channel to return an error through: the adapter panics
/// with a fixed message (aborting in the release profile) instead of
/// substituting a weaker source. No predictable fallback exists.
struct ProtocolCsprng;

impl RngCore for ProtocolCsprng {
    fn next_u32(&mut self) -> u32 {
        let mut bytes = [0u8; 4];
        self.fill_bytes(&mut bytes);
        u32::from_le_bytes(bytes)
    }

    fn next_u64(&mut self) -> u64 {
        let mut bytes = [0u8; 8];
        self.fill_bytes(&mut bytes);
        u64::from_le_bytes(bytes)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        if crate::rng::fill(dest).is_err() {
            panic!("signal: cryptographically secure random source failed");
        }
    }
}

impl CryptoRng for ProtocolCsprng {}

/// Minimal executor for libsignal's protocol futures, which perform no I/O and
/// resolve without a real async runtime.
fn block_on<F: Future>(fut: F) -> F::Output {
    let mut fut = pin!(fut);
    loop {
        match fut.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(value) => return value,
            Poll::Pending => std::thread::yield_now(),
        }
    }
}

pub(crate) fn protocol_address(
    account_id: &str,
    device_id: u32,
) -> Result<ProtocolAddress, SignalError> {
    let device_id = u8::try_from(device_id).map_err(|_| SignalError::InvalidDeviceId)?;
    let device_id = DeviceId::new(device_id).map_err(|_| SignalError::InvalidDeviceId)?;
    Ok(ProtocolAddress::new(account_id.to_owned(), device_id))
}

/// Public part of a generated pre-key bundle, ready to hand to a peer through
/// the (not yet built) server-side pre-key directory.
///
/// The struct carries libsignal's serialized public keys and signatures. It is
/// converted back into a libsignal `PreKeyBundle` by
/// [`ExportedPreKeyBundle::to_pre_key_bundle`], which validates every field;
/// a tampered field is rejected there or fails signature verification during
/// [`SignalDevice::initiate_session`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportedPreKeyBundle {
    /// Sender's registration id.
    pub registration_id: u32,
    /// Sender's device id (`1..=127`).
    pub device_id: u8,
    /// Serialized Signal identity public key.
    pub identity_key: Vec<u8>,
    /// Id of the one-time EC pre-key.
    pub pre_key_id: u32,
    /// Serialized one-time EC pre-key public key.
    pub pre_key_public: Vec<u8>,
    /// Id of the signed EC pre-key.
    pub signed_pre_key_id: u32,
    /// Serialized signed EC pre-key public key.
    pub signed_pre_key_public: Vec<u8>,
    /// Identity-key signature over `signed_pre_key_public`.
    pub signed_pre_key_signature: Vec<u8>,
    /// Id of the Kyber1024 pre-key (PQXDH).
    pub kyber_pre_key_id: u32,
    /// Serialized Kyber1024 pre-key public key.
    pub kyber_pre_key_public: Vec<u8>,
    /// Identity-key signature over `kyber_pre_key_public`.
    pub kyber_pre_key_signature: Vec<u8>,
}

impl ExportedPreKeyBundle {
    /// Rebuilds the libsignal [`PreKeyBundle`], rejecting malformed fields.
    ///
    /// This does not verify the signatures; libsignal verifies them when the
    /// bundle is used in [`SignalDevice::initiate_session`].
    pub fn to_pre_key_bundle(&self) -> Result<PreKeyBundle, SignalError> {
        let device_id = DeviceId::new(self.device_id).map_err(|_| SignalError::InvalidDeviceId)?;
        let identity_key = IdentityKey::decode(&self.identity_key)
            .map_err(|_| SignalError::InvalidPreKeyBundle)?;
        let pre_key_public = PublicKey::deserialize(&self.pre_key_public)
            .map_err(|_| SignalError::InvalidPreKeyBundle)?;
        let signed_pre_key_public = PublicKey::deserialize(&self.signed_pre_key_public)
            .map_err(|_| SignalError::InvalidPreKeyBundle)?;
        let kyber_pre_key_public = kem::PublicKey::deserialize(&self.kyber_pre_key_public)
            .map_err(|_| SignalError::InvalidPreKeyBundle)?;
        PreKeyBundle::new(
            self.registration_id,
            device_id,
            Some((PreKeyId::from(self.pre_key_id), pre_key_public)),
            SignedPreKeyId::from(self.signed_pre_key_id),
            signed_pre_key_public,
            self.signed_pre_key_signature.clone(),
            KyberPreKeyId::from(self.kyber_pre_key_id),
            kyber_pre_key_public,
            self.kyber_pre_key_signature.clone(),
            identity_key,
        )
        .map_err(|_| SignalError::InvalidPreKeyBundle)
    }
}

/// A sealed Signal message: wire bytes plus the kind the transport must carry
/// alongside them so the receiver parses the right message type.
#[derive(Clone, PartialEq, Eq)]
pub struct SealedSignalMessage {
    kind: SignalMessageKind,
    bytes: Vec<u8>,
}

impl SealedSignalMessage {
    /// Wraps transport bytes with the message kind they were received as.
    pub fn from_parts(kind: SignalMessageKind, bytes: Vec<u8>) -> Self {
        Self { kind, bytes }
    }

    /// The kind of message in [`Self::bytes`].
    pub fn kind(&self) -> SignalMessageKind {
        self.kind
    }

    /// The serialized libsignal wire message.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Consumes the wrapper and returns the wire bytes.
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

/// A Signal device: address, identity and protocol state.
///
/// In this slice all state lives in libsignal's in-memory reference store and
/// is lost when the value is dropped. There is no persistence here; the C ABI
/// wrapper lives in `src/ffi.rs` and `src/signal_handle.rs`.
pub struct SignalDevice {
    address: ProtocolAddress,
    registration_id: u32,
    store: PersistentProtocolStore,
}

impl SignalDevice {
    /// Creates a device with a freshly generated Signal identity key pair.
    ///
    /// `device_id` must be in `1..=127`; `registration_id` is stored as the
    /// local registration id libsignal embeds in PreKey messages.
    pub fn new(
        account_id: &str,
        device_id: u32,
        registration_id: u32,
    ) -> Result<Self, SignalError> {
        let address = protocol_address(account_id, device_id)?;
        let identity = IdentityKeyPair::generate(&mut ProtocolCsprng);
        let store = PersistentProtocolStore::new(identity, registration_id);
        Ok(Self {
            address,
            registration_id,
            store,
        })
    }

    /// Recreates a device from bytes produced by
    /// [`Self::serialize_identity_key_pair`].
    pub fn from_identity_serialized(
        account_id: &str,
        device_id: u32,
        registration_id: u32,
        identity_key_pair: &[u8],
    ) -> Result<Self, SignalError> {
        let address = protocol_address(account_id, device_id)?;
        let identity = IdentityKeyPair::try_from(identity_key_pair)
            .map_err(|_| SignalError::InvalidIdentityKey)?;
        let store = PersistentProtocolStore::new(identity, registration_id);
        Ok(Self {
            address,
            registration_id,
            store,
        })
    }

    /// Recreates a device from a blob produced by [`Self::export_state`].
    ///
    /// The blob carries the identity key pair, the registration id, every
    /// session, every pre-key record, the identities of the peers and the
    /// Kyber base-key replay gate, so a restored device continues a
    /// conversation exactly where it stopped.
    ///
    /// A blob bound to another account or another device is refused, as is a
    /// blob of another version, a truncated blob and a blob with trailing
    /// bytes.
    pub fn from_state(
        account_id: &str,
        device_id: u32,
        state: &[u8],
    ) -> Result<Self, SignalError> {
        let address = protocol_address(account_id, device_id)?;
        let store = PersistentProtocolStore::decode(account_id, device_id, state)?;
        let registration_id = store.identity_store.registration_id();
        Ok(Self {
            address,
            registration_id,
            store,
        })
    }

    /// Encodes the whole protocol state of this device into one blob.
    ///
    /// The result contains the identity private key, every session secret and
    /// every pre-key private record. The caller must place it in protected
    /// storage, must never log it and must never send it anywhere.
    pub fn export_state(&self) -> Result<Vec<u8>, SignalError> {
        self.store
            .encode(self.address.name(), u32::from(u8::from(self.address.device_id())))
    }

    /// The device's protocol address (account id and device id).
    pub fn address(&self) -> &ProtocolAddress {
        &self.address
    }

    /// Reports whether a session with `remote_address` already exists.
    ///
    /// The query only reads the session store. It never initiates a session,
    /// never archives an existing one and never advances a ratchet, so a
    /// caller may ask before deciding whether a pre-key bundle is needed
    /// without consuming any key material.
    pub fn has_session(&self, remote_address: &ProtocolAddress) -> Result<bool, SignalError> {
        let record = block_on(self.store.session_store.load_session(remote_address))
            .map_err(map_protocol_error)?;
        Ok(record.is_some())
    }

    /// Serialized public Signal identity key. Safe to hand to a peer or server.
    pub fn identity_public_key(&self) -> Result<Vec<u8>, SignalError> {
        let identity = block_on(self.store.identity_store.get_identity_key_pair())
            .map_err(map_protocol_error)?;
        Ok(identity.identity_key().serialize().to_vec())
    }

    /// Serialized identity key pair, including the private key.
    ///
    /// This is secret material: the caller must pass it straight into protected
    /// storage and never log it or send it anywhere.
    pub fn serialize_identity_key_pair(&self) -> Result<Vec<u8>, SignalError> {
        let identity = block_on(self.store.identity_store.get_identity_key_pair())
            .map_err(map_protocol_error)?;
        Ok(identity.serialize().to_vec())
    }

    /// Generates a one-time EC pre-key, a signed EC pre-key and a signed
    /// Kyber1024 pre-key, saves the private records in this device's store and
    /// returns the public bundle for distribution.
    ///
    /// The signed pre-key and the Kyber pre-key are signed with this device's
    /// identity private key via libsignal's `calculate_signature`.
    pub fn generate_pre_key_bundle(
        &mut self,
        now: SystemTime,
        pre_key_id: u32,
        signed_pre_key_id: u32,
        kyber_pre_key_id: u32,
    ) -> Result<ExportedPreKeyBundle, SignalError> {
        let timestamp = Timestamp::try_from(now).map_err(|_| SignalError::InvalidTimestamp)?;
        let identity = block_on(self.store.identity_store.get_identity_key_pair())
            .map_err(map_protocol_error)?;
        let signing_key = identity.private_key();

        let pre_key = KeyPair::generate(&mut ProtocolCsprng);
        let signed_pre_key = KeyPair::generate(&mut ProtocolCsprng);
        let kyber_pre_key = kem::KeyPair::generate(kem::KeyType::Kyber1024, &mut ProtocolCsprng);

        let signed_pre_key_public = signed_pre_key.public_key.serialize().to_vec();
        let signed_pre_key_signature = signing_key
            .calculate_signature(&signed_pre_key_public, &mut ProtocolCsprng)
            .map_err(|_| SignalError::ProtocolFailure)?
            .to_vec();
        let kyber_pre_key_public = kyber_pre_key.public_key.serialize().to_vec();
        let kyber_pre_key_signature = signing_key
            .calculate_signature(&kyber_pre_key_public, &mut ProtocolCsprng)
            .map_err(|_| SignalError::ProtocolFailure)?
            .to_vec();

        let pre_key_record = PreKeyRecord::new(PreKeyId::from(pre_key_id), &pre_key);
        let signed_pre_key_record = SignedPreKeyRecord::new(
            SignedPreKeyId::from(signed_pre_key_id),
            timestamp,
            &signed_pre_key,
            &signed_pre_key_signature,
        );
        let kyber_pre_key_record = KyberPreKeyRecord::new(
            KyberPreKeyId::from(kyber_pre_key_id),
            timestamp,
            &kyber_pre_key,
            &kyber_pre_key_signature,
        );

        block_on(
            self.store
                .pre_key_store
                .save_pre_key(PreKeyId::from(pre_key_id), &pre_key_record),
        )
        .map_err(map_protocol_error)?;
        block_on(self.store.signed_pre_key_store.save_signed_pre_key(
            SignedPreKeyId::from(signed_pre_key_id),
            &signed_pre_key_record,
        ))
        .map_err(map_protocol_error)?;
        block_on(
            self.store
                .kyber_pre_key_store
                .save_kyber_pre_key(KyberPreKeyId::from(kyber_pre_key_id), &kyber_pre_key_record),
        )
        .map_err(map_protocol_error)?;

        Ok(ExportedPreKeyBundle {
            registration_id: self.registration_id,
            device_id: u8::from(self.address.device_id()),
            identity_key: identity.identity_key().serialize().to_vec(),
            pre_key_id,
            pre_key_public: pre_key.public_key.serialize().to_vec(),
            signed_pre_key_id,
            signed_pre_key_public,
            signed_pre_key_signature,
            kyber_pre_key_id,
            kyber_pre_key_public,
            kyber_pre_key_signature,
        })
    }

    /// Initiator side: establishes a session with `remote_address` from the
    /// peer's exported pre-key bundle.
    ///
    /// The bundle's own `device_id` must equal the device id of
    /// `remote_address`; a mismatch returns
    /// [`SignalError::InvalidPreKeyBundle`] before libsignal is called.
    /// libsignal verifies the signed pre-key and Kyber pre-key signatures but
    /// never cross-checks the bundle's device id against the address, so this
    /// check belongs to the bundle format owner.
    ///
    /// libsignal verifies the bundle signatures against the bundle's identity
    /// key before creating a session. If a session with `remote_address`
    /// already exists, libsignal archives it and installs the newly initiated
    /// one; existing protocol state is left for libsignal's session-management
    /// logic, never overwritten here.
    pub fn initiate_session(
        &mut self,
        remote_address: &ProtocolAddress,
        bundle: &ExportedPreKeyBundle,
        now: SystemTime,
    ) -> Result<(), SignalError> {
        if bundle.device_id != u8::from(remote_address.device_id()) {
            return Err(SignalError::InvalidPreKeyBundle);
        }
        let bundle = bundle.to_pre_key_bundle()?;
        block_on(initiate_session(
            remote_address,
            &self.address,
            &mut self.store.session_store,
            &mut self.store.identity_store,
            &bundle,
            now,
            &mut ProtocolCsprng,
        ))
        .map_err(map_protocol_error)
    }

    /// Encrypts `plaintext` for `remote_address`.
    ///
    /// Until the peer acknowledges the session, libsignal wraps the ciphertext
    /// in a PreKey message (PQXDH handshake material included); afterwards the
    /// result is a Whisper message. The returned kind must travel with the
    /// bytes so the receiver can parse the right message type.
    pub fn seal(
        &mut self,
        remote_address: &ProtocolAddress,
        plaintext: &[u8],
        now: SystemTime,
    ) -> Result<SealedSignalMessage, SignalError> {
        let message = block_on(message_encrypt(
            plaintext,
            remote_address,
            &self.address,
            &mut self.store.session_store,
            &mut self.store.identity_store,
            now,
            &mut ProtocolCsprng,
        ))
        .map_err(map_protocol_error)?;
        let kind = match &message {
            CiphertextMessage::PreKeySignalMessage(_) => SignalMessageKind::PreKey,
            CiphertextMessage::SignalMessage(_) => SignalMessageKind::Whisper,
            _ => return Err(SignalError::ProtocolFailure),
        };
        Ok(SealedSignalMessage {
            kind,
            bytes: message.serialize().to_vec(),
        })
    }

    /// Parses and decrypts a message received from `remote_address`.
    ///
    /// For a `PreKey` message this is also the receiver side of session
    /// establishment: libsignal derives and installs the session only after
    /// the enclosed message authenticates. Any failure returns an error and no
    /// plaintext.
    pub fn open(
        &mut self,
        remote_address: &ProtocolAddress,
        sealed: &SealedSignalMessage,
    ) -> Result<Vec<u8>, SignalError> {
        let message = match sealed.kind() {
            SignalMessageKind::PreKey => {
                let prekey = PreKeySignalMessage::try_from(sealed.bytes())
                    .map_err(|_| SignalError::InvalidMessage)?;
                CiphertextMessage::PreKeySignalMessage(prekey)
            }
            SignalMessageKind::Whisper => {
                let whisper = SignalMessage::try_from(sealed.bytes())
                    .map_err(|_| SignalError::InvalidMessage)?;
                CiphertextMessage::SignalMessage(whisper)
            }
        };
        block_on(message_decrypt(
            &message,
            remote_address,
            &self.address,
            &mut self.store.session_store,
            &mut self.store.identity_store,
            &mut self.store.pre_key_store,
            &self.store.signed_pre_key_store,
            &mut self.store.kyber_pre_key_store,
            &mut ProtocolCsprng,
        ))
        .map_err(map_decrypt_error)
    }
}
