// Instantiate the wasm32 build of probes/device-sig-wasm and compare its
// 21-bit result with the native runner's output.
//
// Expected (all 7 vectors pass all three check groups):
//   verify bits 0..7   = 0x7f
//   cbor   bits 7..14  = 0x7f << 7
//   reject bits 14..21 = 0x7f << 14
//   combined           = 0x1fffff
import { readFile } from "node:fs/promises";

const EXPECTED = 0x1fffff;
const wasmPath = process.argv[2] ?? "target/wasm32-unknown-unknown/release/device_sig_wasm_probe.wasm";
const nativeMask = process.argv[3];

const bytes = await readFile(wasmPath);
const { instance } = await WebAssembly.instantiate(bytes, {});
const wasmMask = instance.exports.run() >>> 0;

console.log(`native mask: ${nativeMask ?? "(not provided)"}`);
console.log(`wasm   mask: 0x${wasmMask.toString(16)}`);
console.log(`expected   : 0x${EXPECTED.toString(16)}`);

if (wasmMask !== EXPECTED) {
  console.error("wasm verification mask mismatch");
  process.exit(1);
}
if (nativeMask !== undefined && Number.parseInt(nativeMask, 16) !== wasmMask) {
  console.error("native and wasm masks differ");
  process.exit(1);
}
console.log("native and wasm agree on all 7 vectors");
