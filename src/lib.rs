//! Shared end-to-end encryption primitives for the Secure OpenIM workspace.
//!
//! The crate wires mature implementations behind a versioned C ABI and proves
//! that the same source tree builds for a native static library and for
//! `wasm32-unknown-unknown`. It still defines no protocol: the key schedule,
//! the ratchet and the group state belong to later phases.
//!
//! What it does own is the device identity cryptography of ADR 0004: Ed25519
//! key generation, signing and verification, with private material kept behind
//! opaque handles (see [`ed25519`]).
//!
//! The module layout mirrors the boundary described in AGENTS.md section 8.2:
//! platform code never touches key material directly, it goes through the
//! [`ffi`] surface.

pub mod aead;
pub mod attachment;
pub mod attachment_aad;
// Streaming attachment container handles for the C ABI. Native only, because
// the registry needs the standard library synchronisation primitives.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) mod attachment_stream;
pub mod ed25519;
pub mod error;
pub mod ffi;
pub mod rng;
// Signal Protocol 1:1 sessions (libsignal) are native-only in this slice: the
// libsignal dependency graph needs a wasm randomness backend before it can be
// built for wasm32-unknown-unknown, and that choice is not made here.
#[cfg(not(target_arch = "wasm32"))]
pub mod signal;
// Persistent, serializable implementations of the libsignal store traits.
// Native only, for the same reason as `signal`.
#[cfg(not(target_arch = "wasm32"))]
pub mod signal_store;
// Handle registry, bundle codec and error mapping for the Signal C ABI.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) mod signal_handle;
// MLS (RFC 9420) group core over OpenMLS, native-only in this slice.
#[cfg(not(target_arch = "wasm32"))]
pub mod mls;
// Handle registry and boundary limits for the MLS C ABI. Native only, for the
// same reason as `mls`.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) mod mls_handle;

pub use aead::{open, seal, AEAD_KEY_LEN, AEAD_NONCE_LEN, AEAD_TAG_LEN};
pub use attachment::{
    ATTACHMENT_DEFAULT_CHUNK_SIZE, ATTACHMENT_FORMAT_VERSION, ATTACHMENT_HEADER_LEN,
    ATTACHMENT_KEY_LEN, ATTACHMENT_MAX_CHUNK_SIZE, ATTACHMENT_MIN_CHUNK_SIZE, ATTACHMENT_TAG_LEN,
};
pub use ed25519::{ED25519_PUBLIC_KEY_LEN, ED25519_SEED_LEN, ED25519_SIGNATURE_LEN};
pub use error::{
    Error, E2EE_ERR_AEAD_FAILURE, E2EE_ERR_INVALID_CHUNK_SIZE, E2EE_ERR_INVALID_FORMAT, E2EE_ERR_OK,
};

/// Semantic version of this crate, as reported through the C ABI.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// ABI version of the C surface in [`ffi`].
///
/// The host must reject a library whose ABI version differs from the one it was
/// compiled against: a mismatch means struct layouts, buffer ownership or error
/// codes may have changed, and continuing would risk reading freed memory or
/// misinterpreting a status code as success.
///
/// Bump this whenever a function signature, an ownership rule or an error code
/// changes. Adding a new function is backwards compatible and does not bump it.
pub const ABI_VERSION: u32 = 1;
