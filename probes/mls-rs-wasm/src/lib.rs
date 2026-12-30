//! Minimal probe: only checks that the mls-rs stack compiles for
//! wasm32-unknown-unknown. No protocol behaviour is exercised here.

pub fn probe_marker() -> u32 {
    42
}
