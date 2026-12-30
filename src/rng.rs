//! Randomness.
//!
//! `wasm32-unknown-unknown` has no ambient entropy source, so the module must
//! not call into the operating system there. Instead it imports a host
//! function, which the Go WASM side provides from `crypto.getRandomValues`.
//!
//! On a native target the operating system CSPRNG is used directly. Neither
//! path ever falls back to a weaker source: if the host cannot supply
//! randomness, the call fails with [`crate::error::E2EE_ERR_RNG_FAILURE`] and
//! the caller must abort the operation rather than proceed.

use crate::error::Error;

#[cfg(not(target_arch = "wasm32"))]
/// Fills `buf` with cryptographically secure random bytes.
pub fn fill(buf: &mut [u8]) -> Result<(), Error> {
    getrandom::getrandom(buf).map_err(|_| Error::RngFailure)
}

#[cfg(target_arch = "wasm32")]
// The attribute is required, not cosmetic: without it rust-lld treats the
// symbol as an unresolved definition and the wasm32 cdylib fails to link. With
// it the symbol becomes an import from the module "e2ee_host", which the Go
// WASM host must provide when it instantiates the module.
#[link(wasm_import_module = "e2ee_host")]
extern "C" {
    /// Host-provided CSPRNG.
    ///
    /// Must write exactly `len` bytes to `out` and return 0, or return a
    /// non-zero status without writing anything.
    fn e2ee_host_random_fill(out: *mut u8, len: usize) -> i32;
}

#[cfg(target_arch = "wasm32")]
/// Fills `buf` with random bytes supplied by the host.
///
/// The import is declared but never linked on the native target, so a wasm
/// module that is instantiated without the import fails loudly instead of
/// silently producing predictable bytes.
pub fn fill(buf: &mut [u8]) -> Result<(), Error> {
    if buf.is_empty() {
        return Ok(());
    }
    // SAFETY: `buf` is a valid, exclusively borrowed slice of `len` bytes, and
    // the imported function is documented to write exactly `len` bytes.
    let status = unsafe { e2ee_host_random_fill(buf.as_mut_ptr(), buf.len()) };
    if status == 0 {
        Ok(())
    } else {
        Err(Error::RngFailure)
    }
}
