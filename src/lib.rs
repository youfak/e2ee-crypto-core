//! Shared end-to-end encryption primitives for the Secure OpenIM workspace.
//!
//! This crate is the feasibility proof for task T1.3. It deliberately does not
//! define a protocol: it wires a mature AEAD behind a versioned C ABI and
//! proves that the same source tree builds for a native static library and for
//! `wasm32-unknown-unknown`.
//!
//! The module layout mirrors the boundary described in AGENTS.md section 8.2:
//! platform code never touches key material directly, it goes through the
//! [`ffi`] surface.

pub mod aead;
pub mod error;
pub mod ffi;
pub mod rng;

pub use aead::{open, seal, AEAD_KEY_LEN, AEAD_NONCE_LEN, AEAD_TAG_LEN};
pub use error::{Error, E2EE_ERR_AEAD_FAILURE, E2EE_ERR_OK};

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
