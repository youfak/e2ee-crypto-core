// Instantiates the libsignal wasm32 probe directly (no wasm-bindgen glue) and
// supplies the single host import e2ee_host.e2ee_host_random_fill from Node's
// Web Crypto CSPRNG. Requires the module to have been built with
// CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUSTFLAGS=--cfg getrandom_backend="custom".
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const here = path.dirname(fileURLToPath(import.meta.url));
const wasmPath = process.argv[2] ?? path.join(
  here, 'target', 'wasm32-unknown-unknown', 'release', 'libsignal_wasm_probe.wasm'
);
const bytes = await readFile(path.resolve(wasmPath));
let memory;
let rngCalls = 0;
let rngBytes = 0;
const imports = {
  e2ee_host: {
    e2ee_host_random_fill(ptr, len) {
      if (!memory) throw new Error('RNG called before memory was available');
      const view = new Uint8Array(memory.buffer, ptr, len);
      globalThis.crypto.getRandomValues(view);
      rngCalls++;
      rngBytes += len;
      return 0;
    },
  },
};
const { instance } = await WebAssembly.instantiate(bytes, imports);
memory = instance.exports.memory;
if (typeof instance.exports.probe_libsignal_roundtrip !== 'function') {
  throw new Error('missing export probe_libsignal_roundtrip');
}
const result = instance.exports.probe_libsignal_roundtrip();
console.log(JSON.stringify({
  result,
  rngCalls,
  rngBytes,
  ok: result === 0,
  status: result === 0 ? 'LIBSIGNAL_WASM_OK' : 'LIBSIGNAL_WASM_FAIL',
}));
if (result !== 0) process.exitCode = 1;
