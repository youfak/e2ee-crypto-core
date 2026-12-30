//! Opens an attachment container given on the command line and prints the
//! plaintext as hex.
//!
//! Used by `probes/attachment-wasm/verify.mjs` to prove that a container
//! sealed by the wasm32 build opens on the native target.
//!
//! ```bash
//! cargo run --example attachment_interop -- <key hex> <aad> <container hex>
//! ```

use e2ee_crypto_core::attachment;

fn unhex(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    assert_eq!(bytes.len() % 2, 0, "odd hex length");
    bytes
        .chunks(2)
        .map(|pair| {
            let hi = (pair[0] as char).to_digit(16).expect("hex") as u8;
            let lo = (pair[1] as char).to_digit(16).expect("hex") as u8;
            (hi << 4) | lo
        })
        .collect()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 4 {
        eprintln!("usage: attachment_interop <key hex> <aad> <container hex>");
        std::process::exit(2);
    }
    let key: [u8; attachment::ATTACHMENT_KEY_LEN] =
        unhex(&args[1]).try_into().expect("key must be 32 bytes");
    let aad = args[2].as_bytes();
    let container = unhex(&args[3]);
    match attachment::open(&key, aad, &container) {
        Ok(plaintext) => {
            let hex: String = plaintext.iter().map(|b| format!("{b:02x}")).collect();
            println!("PLAINTEXT={hex}");
        }
        Err(e) => {
            eprintln!("OPEN_FAILED code={}", e.code());
            std::process::exit(1);
        }
    }
}
