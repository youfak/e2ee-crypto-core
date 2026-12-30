//! Variant probe: `openmls/js` enabled + getrandom `custom` backend routed to
//! the Go-host-provided `e2ee_host.e2ee_host_random_fill`.

use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::OpenMlsProvider;
use openmls_traits::random::OpenMlsRand;

#[cfg(target_arch = "wasm32")]
#[link(wasm_import_module = "e2ee_host")]
extern "C" {
    fn e2ee_host_random_fill(out: *mut u8, len: usize) -> i32;
}

/// Required by getrandom's `custom` backend. Selected when building with
/// `--cfg getrandom_backend="custom"`.
///
/// # Safety
/// `dest` must be valid for `len` bytes of writes.
#[no_mangle]
pub unsafe extern "Rust" fn __getrandom_v03_custom(
    dest: *mut u8,
    len: usize,
) -> Result<(), getrandom::Error> {
    #[cfg(target_arch = "wasm32")]
    {
        let status = unsafe { e2ee_host_random_fill(dest, len) };
        if status == 0 {
            Ok(())
        } else {
            Err(getrandom::Error::new_custom(1))
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (dest, len);
        Err(getrandom::Error::UNSUPPORTED)
    }
}

/// Exported so the RNG path is retained by the linker.
#[no_mangle]
pub extern "C" fn probe_rng_len8() -> u32 {
    let provider = OpenMlsRustCrypto::default();
    match provider.rand().random_array::<8>() {
        Ok(_) => 0,
        Err(_) => 2,
    }
}

/// Exported so the wall-clock path (openmls uses the same web-time crate for
/// leaf-node lifetimes and past-epoch timestamps) is retained by the linker.
#[no_mangle]
pub extern "C" fn probe_now_millis() -> i64 {
    web_time::SystemTime::now()
        .duration_since(web_time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(-1)
}
