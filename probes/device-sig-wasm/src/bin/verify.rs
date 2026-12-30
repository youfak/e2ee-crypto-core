//! Native runner for the same checks the wasm32 module performs. Both print
//! the 21-bit mask; the Node script compares the wasm result with EXPECTED.

fn main() {
    println!("{:x}", device_sig_wasm_probe::run_checks());
}
