//! Minimal reproducer: builds the MLS stack for wasm32-unknown-unknown with
//! openmls' `js` feature enabled, and links the getrandom wasm backend so the
//! produced wasm's import section can be inspected.

use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::OpenMlsProvider;
use openmls_traits::random::OpenMlsRand;

/// Draws 8 random bytes from the provider RNG.
pub fn probe_rng_array() -> Option<[u8; 8]> {
    let provider = OpenMlsRustCrypto::default();
    provider.rand().random_array::<8>().ok()
}

/// Marker used by the build-only check.
pub fn probe_marker() -> u32 {
    42
}

/// Exported so the linker keeps the RNG path; returns 0 on success.
///
/// # Safety
/// `out` must be valid for `len` bytes of writes.
#[no_mangle]
pub unsafe extern "C" fn probe_fill_random(out: *mut u8, len: usize) -> u32 {
    if out.is_null() {
        return 1;
    }
    let buf = unsafe { core::slice::from_raw_parts_mut(out, len) };
    match getrandom::fill(buf) {
        Ok(()) => 0,
        Err(_) => 2,
    }
}
