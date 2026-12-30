// Instantiate the wasm32 build of probes/device-sig-wasm and compare its
// 30-bit result with the native runner's output.
//
// Expected (all 10 vectors pass all three check groups):
//   verify bits 0..10  = 0x3ff
//   cbor   bits 10..20 = 0x3ff << 10
//   reject bits 20..30 = 0x3ff << 20
//   combined           = 0x3fffffff
import { readFile } from "node:fs/promises";

const EXPECTED = 0x3fffffff;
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
console.log("native and wasm agree on all 10 vectors");
