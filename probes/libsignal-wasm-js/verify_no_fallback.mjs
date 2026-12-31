// Negative control for DEC-32: when the Web Crypto CSPRNG is unavailable the
// probe must fail loudly. It must never silently fall back to a weaker source
// or return a successful round trip.
// Usage: node verify_no_fallback.mjs [path-to-generated-js]
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const here = path.dirname(fileURLToPath(import.meta.url));
const jsPath = process.argv[2] ?? path.join(here, 'pkg', 'libsignal_wasm_js_probe.js');
const wasmPath = path.join(path.dirname(path.resolve(jsPath)), 'libsignal_wasm_js_probe_bg.wasm');
const wasmBytes = await readFile(wasmPath);

// Break the only randomness source the module is allowed to use.
let calls = 0;
globalThis.crypto.getRandomValues = () => {
  calls++;
  throw new Error('CSPRNG unavailable (negative control)');
};

const mod = await import(new URL('file://' + path.resolve(jsPath)));
await mod.default({ module_or_path: wasmBytes });

let result = null;
let threw = null;
try {
  result = mod.probe_libsignal_roundtrip();
} catch (e) {
  threw = e && e.message ? e.message : String(e);
}

// A successful round trip here would mean entropy came from somewhere else.
const ok = calls > 0 && result !== 0;
console.log(JSON.stringify({
  calls,
  result,
  threw,
  ok,
  status: ok ? 'NO_FALLBACK_OK' : 'NO_FALLBACK_FAIL',
}));
if (!ok) process.exitCode = 1;
