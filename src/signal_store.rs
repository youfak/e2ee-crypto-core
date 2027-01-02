//! Persistent, serializable implementations of the libsignal store traits.
//!
//! libsignal's reference stores ([`InMemSignalProtocolStore`]) keep every
//! record in private fields that cannot be enumerated, so a device built on
//! them loses its identity, its sessions, its pre-key inventory and its replay
//! protection the moment the value is dropped. This module provides the same
//! five stores backed by ordered maps that can be encoded into one versioned
//! blob and decoded again, so an application restart keeps the device exactly
//! as it was.
//!
//! # What this module is not
//!
//! It implements no cryptography. Every key agreement, ratchet step and
//! signature operation still happens inside libsignal; this module only decides
//! where libsignal's own records are kept and how they are written down.
//! The encoding is a plain container: it is not authenticated and not
//! encrypted, so the caller must place the blob in protected storage.
//!
//! # Semantics
//!
//! The behaviour of every trait method is the one libsignal's reference store
//! implements, including trust-on-first-use in
//! [`IdentityKeyStore::is_trusted_identity`] and the base-key replay gate in
//! [`KyberPreKeyStore::mark_kyber_pre_key_used`]. Nothing is relaxed.

use std::collections::BTreeMap;

use async_trait::async_trait;
use libsignal_protocol::{
    CiphertextMessageType, Direction, GenericSignedPreKey, IdentityChange, IdentityKey,
    IdentityKeyPair, IdentityKeyStore, KyberPreKeyId, KyberPreKeyRecord, KyberPreKeyStore,
    PreKeyId, PreKeyRecord, PreKeyStore, ProtocolAddress, PublicKey, SessionRecord, SessionStore,
    SignalProtocolError, SignedPreKeyId, SignedPreKeyRecord, SignedPreKeyStore,
};

use crate::signal::SignalError;

/// The result type the libsignal store traits use. libsignal keeps its own
/// `Result` alias private, so it is restated here.
type SignalResult<T> = std::result::Result<T, SignalProtocolError>;

/// Version byte of the state blob. A blob with any other version is refused
/// instead of being interpreted.
pub const STATE_VERSION: u8 = 1;

/// Largest accepted state blob, in bytes (16 MiB). A larger input is refused
/// before any allocation is sized from it.
pub const STATE_MAX_LEN: usize = 16 * 1024 * 1024;

/// A protocol address reduced to the two values that identify it.
type AddressKey = (String, u8);

fn address_key(address: &ProtocolAddress) -> AddressKey {
    (
        address.name().to_owned(),
        u8::from(address.device_id()),
    )
}

// ---------------------------------------------------------------------------
// Identity
// ---------------------------------------------------------------------------

/// Identity store whose records can be written down and read back.
pub struct PersistentIdentityStore {
    key_pair: IdentityKeyPair,
    registration_id: u32,
    known_keys: BTreeMap<AddressKey, IdentityKey>,
}

impl PersistentIdentityStore {
    /// Creates an identity store for one local identity.
    pub fn new(key_pair: IdentityKeyPair, registration_id: u32) -> Self {
        Self {
            key_pair,
            registration_id,
            known_keys: BTreeMap::new(),
        }
    }

    /// The local registration id.
    pub fn registration_id(&self) -> u32 {
        self.registration_id
    }
}

#[async_trait(?Send)]
impl IdentityKeyStore for PersistentIdentityStore {
    async fn get_identity_key_pair(&self) -> SignalResult<IdentityKeyPair> {
        Ok(self.key_pair)
    }

    async fn get_local_registration_id(&self) -> SignalResult<u32> {
        Ok(self.registration_id)
    }

    async fn save_identity(
        &mut self,
        address: &ProtocolAddress,
        identity: &IdentityKey,
    ) -> SignalResult<IdentityChange> {
        let key = address_key(address);
        match self.known_keys.get(&key) {
            None => {
                self.known_keys.insert(key, *identity);
                Ok(IdentityChange::NewOrUnchanged)
            }
            Some(stored) if stored == identity => Ok(IdentityChange::NewOrUnchanged),
            Some(_) => {
                self.known_keys.insert(key, *identity);
                Ok(IdentityChange::ReplacedExisting)
            }
        }
    }

    async fn is_trusted_identity(
        &self,
        address: &ProtocolAddress,
        identity: &IdentityKey,
        _direction: Direction,
    ) -> SignalResult<bool> {
        // Trust on first use, exactly as libsignal's reference store does.
        match self.known_keys.get(&address_key(address)) {
            None => Ok(true),
            Some(stored) => Ok(stored == identity),
        }
    }

    async fn get_identity(&self, address: &ProtocolAddress) -> SignalResult<Option<IdentityKey>> {
        Ok(self.known_keys.get(&address_key(address)).copied())
    }
}

// ---------------------------------------------------------------------------
// Sessions
// ---------------------------------------------------------------------------

/// Session store whose records can be written down and read back.
#[derive(Default)]
pub struct PersistentSessionStore {
    sessions: BTreeMap<AddressKey, SessionRecord>,
}

impl PersistentSessionStore {
    /// Creates an empty session store.
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait(?Send)]
impl SessionStore for PersistentSessionStore {
    async fn load_session(&self, address: &ProtocolAddress) -> SignalResult<Option<SessionRecord>> {
        Ok(self.sessions.get(&address_key(address)).cloned())
    }

    async fn store_session(
        &mut self,
        address: &ProtocolAddress,
        record: &SessionRecord,
    ) -> SignalResult<()> {
        self.sessions.insert(address_key(address), record.clone());
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Pre-keys
// ---------------------------------------------------------------------------

/// One-time EC pre-key store.
#[derive(Default)]
pub struct PersistentPreKeyStore {
    pre_keys: BTreeMap<u32, PreKeyRecord>,
}

impl PersistentPreKeyStore {
    /// Creates an empty pre-key store.
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait(?Send)]
impl PreKeyStore for PersistentPreKeyStore {
    async fn get_pre_key(&self, id: PreKeyId) -> SignalResult<PreKeyRecord> {
        self.pre_keys
            .get(&u32::from(id))
            .cloned()
            .ok_or(SignalProtocolError::InvalidPreKeyId)
    }

    async fn save_pre_key(&mut self, id: PreKeyId, record: &PreKeyRecord) -> SignalResult<()> {
        self.pre_keys.insert(u32::from(id), record.clone());
        Ok(())
    }

    async fn remove_pre_key(&mut self, id: PreKeyId) -> SignalResult<()> {
        self.pre_keys.remove(&u32::from(id));
        Ok(())
    }
}

/// Signed EC pre-key store.
#[derive(Default)]
pub struct PersistentSignedPreKeyStore {
    signed_pre_keys: BTreeMap<u32, SignedPreKeyRecord>,
}

impl PersistentSignedPreKeyStore {
    /// Creates an empty signed pre-key store.
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait(?Send)]
impl SignedPreKeyStore for PersistentSignedPreKeyStore {
    async fn get_signed_pre_key(&self, id: SignedPreKeyId) -> SignalResult<SignedPreKeyRecord> {
        self.signed_pre_keys
            .get(&u32::from(id))
            .cloned()
            .ok_or(SignalProtocolError::InvalidSignedPreKeyId)
    }

    async fn save_signed_pre_key(
        &mut self,
        id: SignedPreKeyId,
        record: &SignedPreKeyRecord,
    ) -> SignalResult<()> {
        self.signed_pre_keys.insert(u32::from(id), record.clone());
        Ok(())
    }
}

/// Signed Kyber pre-key store, including the base-key replay gate.
#[derive(Default)]
pub struct PersistentKyberPreKeyStore {
    kyber_pre_keys: BTreeMap<u32, KyberPreKeyRecord>,
    base_keys_seen: BTreeMap<(u32, u32), Vec<Vec<u8>>>,
}

impl PersistentKyberPreKeyStore {
    /// Creates an empty Kyber pre-key store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Records that `base_key` was used with this pair of pre-key ids.
    ///
    /// A repeated use of the same base key with the same pre-keys is refused:
    /// that is how a replayed PQXDH initiation is detected, and the record
    /// therefore has to survive a restart as well.
    pub fn mark_used(
        &mut self,
        kyber_pre_key_id: KyberPreKeyId,
        ec_pre_key_id: SignedPreKeyId,
        base_key: &PublicKey,
    ) -> SignalResult<()> {
        let serialized = base_key.serialize().to_vec();
        let seen = self
            .base_keys_seen
            .entry((u32::from(kyber_pre_key_id), u32::from(ec_pre_key_id)))
            .or_default();
        if seen.contains(&serialized) {
            return Err(SignalProtocolError::InvalidMessage(
                CiphertextMessageType::PreKey,
                "reused base key".to_owned(),
            ));
        }
        seen.push(serialized);
        Ok(())
    }
}

#[async_trait(?Send)]
impl KyberPreKeyStore for PersistentKyberPreKeyStore {
    async fn get_kyber_pre_key(&self, id: KyberPreKeyId) -> SignalResult<KyberPreKeyRecord> {
        self.kyber_pre_keys
            .get(&u32::from(id))
            .cloned()
            .ok_or(SignalProtocolError::InvalidKyberPreKeyId)
    }

    async fn save_kyber_pre_key(
        &mut self,
        id: KyberPreKeyId,
        record: &KyberPreKeyRecord,
    ) -> SignalResult<()> {
        self.kyber_pre_keys.insert(u32::from(id), record.clone());
        Ok(())
    }

    async fn mark_kyber_pre_key_used(
        &mut self,
        kyber_pre_key_id: KyberPreKeyId,
        ec_pre_key_id: SignedPreKeyId,
        base_key: &PublicKey,
    ) -> SignalResult<()> {
        self.mark_used(kyber_pre_key_id, ec_pre_key_id, base_key)
    }
}

// ---------------------------------------------------------------------------
// Aggregate
// ---------------------------------------------------------------------------

/// The five stores of one device, in the shape libsignal's session
/// management functions expect.
pub struct PersistentProtocolStore {
    /// Session records.
    pub session_store: PersistentSessionStore,
    /// One-time EC pre-keys.
    pub pre_key_store: PersistentPreKeyStore,
    /// Signed EC pre-keys.
    pub signed_pre_key_store: PersistentSignedPreKeyStore,
    /// Signed Kyber pre-keys and the base-key replay gate.
    pub kyber_pre_key_store: PersistentKyberPreKeyStore,
    /// The local identity and the identities of the peers.
    pub identity_store: PersistentIdentityStore,
}

impl PersistentProtocolStore {
    /// Creates the stores of one local identity.
    pub fn new(key_pair: IdentityKeyPair, registration_id: u32) -> Self {
        Self {
            session_store: PersistentSessionStore::new(),
            pre_key_store: PersistentPreKeyStore::new(),
            signed_pre_key_store: PersistentSignedPreKeyStore::new(),
            kyber_pre_key_store: PersistentKyberPreKeyStore::new(),
            identity_store: PersistentIdentityStore::new(key_pair, registration_id),
        }
    }

    /// Encodes the whole state into one versioned blob.
    ///
    /// The blob is bound to the address it was produced for; decoding it for
    /// another account or another device is refused.
    ///
    /// The result contains the identity private key, every session secret and
    /// every pre-key private record. The caller must place it in protected
    /// storage and must never log it.
    pub fn encode(&self, account_id: &str, device_id: u32) -> Result<Vec<u8>, SignalError> {
        let mut out = Writer::new();
        out.u8(STATE_VERSION);
        out.u32(self.identity_store.registration_id);
        out.blob(account_id.as_bytes())?;
        out.u32(device_id);
        out.blob(&self.identity_store.key_pair.serialize())?;

        out.u32(u32_of(self.identity_store.known_keys.len())?);
        for ((name, device), identity) in &self.identity_store.known_keys {
            out.blob(name.as_bytes())?;
            out.u32(u32::from(*device));
            out.blob(&identity.serialize())?;
        }

        out.u32(u32_of(self.session_store.sessions.len())?);
        for ((name, device), record) in &self.session_store.sessions {
            out.blob(name.as_bytes())?;
            out.u32(u32::from(*device));
            out.blob(&record.serialize().map_err(|_| SignalError::InvalidState)?)?;
        }

        out.u32(u32_of(self.pre_key_store.pre_keys.len())?);
        for (id, record) in &self.pre_key_store.pre_keys {
            out.u32(*id);
            out.blob(&record.serialize().map_err(|_| SignalError::InvalidState)?)?;
        }

        out.u32(u32_of(self.signed_pre_key_store.signed_pre_keys.len())?);
        for (id, record) in &self.signed_pre_key_store.signed_pre_keys {
            out.u32(*id);
            out.blob(&record.serialize().map_err(|_| SignalError::InvalidState)?)?;
        }

        out.u32(u32_of(self.kyber_pre_key_store.kyber_pre_keys.len())?);
        for (id, record) in &self.kyber_pre_key_store.kyber_pre_keys {
            out.u32(*id);
            out.blob(&record.serialize().map_err(|_| SignalError::InvalidState)?)?;
        }

        out.u32(u32_of(self.kyber_pre_key_store.base_keys_seen.len())?);
        for ((kyber_id, ec_id), keys) in &self.kyber_pre_key_store.base_keys_seen {
            out.u32(*kyber_id);
            out.u32(*ec_id);
            out.u32(u32_of(keys.len())?);
            for key in keys {
                out.blob(key)?;
            }
        }

        if out.len() > STATE_MAX_LEN {
            return Err(SignalError::InvalidState);
        }
        Ok(out.finish())
    }

    /// Decodes a blob produced by [`Self::encode`].
    ///
    /// Every structural defect is refused: a wrong version, a length that runs
    /// past the input, a value that libsignal rejects, trailing bytes, an
    /// oversized input and a blob bound to another account or device.
    pub fn decode(
        account_id: &str,
        device_id: u32,
        blob: &[u8],
    ) -> Result<Self, SignalError> {
        if blob.is_empty() || blob.len() > STATE_MAX_LEN {
            return Err(SignalError::InvalidState);
        }
        let mut reader = Reader::new(blob);
        if reader.u8()? != STATE_VERSION {
            return Err(SignalError::InvalidState);
        }
        let registration_id = reader.u32()?;
        let stored_account = reader.blob()?;
        if stored_account != account_id.as_bytes() {
            return Err(SignalError::InvalidState);
        }
        if reader.u32()? != device_id {
            return Err(SignalError::InvalidState);
        }
        let key_pair_bytes = reader.blob()?;
        let key_pair =
            IdentityKeyPair::try_from(key_pair_bytes.as_slice()).map_err(|_| SignalError::InvalidState)?;

        let mut identity_store = PersistentIdentityStore::new(key_pair, registration_id);

        let identity_count = reader.u32()?;
        for _ in 0..identity_count {
            let name = reader.blob()?;
            let name = String::from_utf8(name).map_err(|_| SignalError::InvalidState)?;
            let device = u8::try_from(reader.u32()?).map_err(|_| SignalError::InvalidState)?;
            let identity_bytes = reader.blob()?;
            let identity = IdentityKey::try_from(identity_bytes.as_slice())
                .map_err(|_| SignalError::InvalidState)?;
            identity_store.known_keys.insert((name, device), identity);
        }

        let mut session_store = PersistentSessionStore::new();
        let session_count = reader.u32()?;
        for _ in 0..session_count {
            let name = reader.blob()?;
            let name = String::from_utf8(name).map_err(|_| SignalError::InvalidState)?;
            let device = u8::try_from(reader.u32()?).map_err(|_| SignalError::InvalidState)?;
            let record_bytes = reader.blob()?;
            let record = SessionRecord::deserialize(&record_bytes)
                .map_err(|_| SignalError::InvalidState)?;
            session_store.sessions.insert((name, device), record);
        }

        let mut pre_key_store = PersistentPreKeyStore::new();
        let pre_key_count = reader.u32()?;
        for _ in 0..pre_key_count {
            let id = reader.u32()?;
            let record_bytes = reader.blob()?;
            let record =
                PreKeyRecord::deserialize(&record_bytes).map_err(|_| SignalError::InvalidState)?;
            pre_key_store.pre_keys.insert(id, record);
        }

        let mut signed_pre_key_store = PersistentSignedPreKeyStore::new();
        let signed_count = reader.u32()?;
        for _ in 0..signed_count {
            let id = reader.u32()?;
            let record_bytes = reader.blob()?;
            let record = SignedPreKeyRecord::deserialize(&record_bytes)
                .map_err(|_| SignalError::InvalidState)?;
            signed_pre_key_store.signed_pre_keys.insert(id, record);
        }

        let mut kyber_pre_key_store = PersistentKyberPreKeyStore::new();
        let kyber_count = reader.u32()?;
        for _ in 0..kyber_count {
            let id = reader.u32()?;
            let record_bytes = reader.blob()?;
            let record = KyberPreKeyRecord::deserialize(&record_bytes)
                .map_err(|_| SignalError::InvalidState)?;
            kyber_pre_key_store.kyber_pre_keys.insert(id, record);
        }

        let seen_count = reader.u32()?;
        for _ in 0..seen_count {
            let kyber_id = reader.u32()?;
            let ec_id = reader.u32()?;
            let key_count = reader.u32()?;
            let mut keys = Vec::with_capacity(usize::try_from(key_count).map_err(|_| SignalError::InvalidState)?);
            for _ in 0..key_count {
                keys.push(reader.blob()?);
            }
            kyber_pre_key_store
                .base_keys_seen
                .insert((kyber_id, ec_id), keys);
        }

        if !reader.is_finished() {
            return Err(SignalError::InvalidState);
        }

        Ok(Self {
            session_store,
            pre_key_store,
            signed_pre_key_store,
            kyber_pre_key_store,
            identity_store,
        })
    }
}

fn u32_of(len: usize) -> Result<u32, SignalError> {
    u32::try_from(len).map_err(|_| SignalError::InvalidState)
}

struct Writer {
    bytes: Vec<u8>,
}

impl Writer {
    fn new() -> Self {
        Self {
            bytes: Vec::with_capacity(1024),
        }
    }

    fn len(&self) -> usize {
        self.bytes.len()
    }

    fn u8(&mut self, value: u8) {
        self.bytes.push(value);
    }

    fn u32(&mut self, value: u32) {
        self.bytes.extend_from_slice(&value.to_le_bytes());
    }

    fn blob(&mut self, value: &[u8]) -> Result<(), SignalError> {
        self.u32(u32_of(value.len())?);
        self.bytes.extend_from_slice(value);
        Ok(())
    }

    fn finish(self) -> Vec<u8> {
        self.bytes
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], SignalError> {
        let remaining = self.bytes.len().saturating_sub(self.offset);
        if len > remaining {
            return Err(SignalError::InvalidState);
        }
        let start = self.offset;
        let end = start + len;
        self.offset = end;
        Ok(&self.bytes[start..end])
    }

    fn u8(&mut self) -> Result<u8, SignalError> {
        match self.take(1)? {
            [byte] => Ok(*byte),
            _ => Err(SignalError::InvalidState),
        }
    }

    fn u32(&mut self) -> Result<u32, SignalError> {
        let bytes = self.take(4)?;
        let array: [u8; 4] = bytes.try_into().map_err(|_| SignalError::InvalidState)?;
        Ok(u32::from_le_bytes(array))
    }

    fn blob(&mut self) -> Result<Vec<u8>, SignalError> {
        let len = usize::try_from(self.u32()?).map_err(|_| SignalError::InvalidState)?;
        Ok(self.take(len)?.to_vec())
    }

    fn is_finished(&self) -> bool {
        self.offset == self.bytes.len()
    }
}
