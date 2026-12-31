// Runs the wasm-bindgen module in Node with the real Web Crypto CSPRNG and
// asserts that the module carries no custom-backend hook and no host import.
// Usage: node verify_node.mjs [path-to-generated-js]
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const here = path.dirname(fileURLToPath(import.meta.url));
const jsPath = process.argv[2] ?? path.join(here, 'pkg', 'libsignal_wasm_js_probe.js');
const wasmPath = path.join(path.dirname(path.resolve(jsPath)), 'libsignal_wasm_js_probe_bg.wasm');

const wasmBytes = await readFile(wasmPath);
const module = await WebAssembly.compile(wasmBytes);
const imports = WebAssembly.Module.imports(module);
const exports = WebAssembly.Module.exports(module);

const importModules = [...new Set(imports.map((i) => i.module))].sort();
const exportNames = exports.map((e) => e.name);

// The wasm_js backend reaches Web Crypto through a wasm-bindgen import, so the
// binding must be present in the module's import table.
const randomImports = imports
  .map((i) => i.name)
  .filter((n) => n.toLowerCase().includes('getrandomvalues'))
  .sort();

// The DEC-32 path must not carry the custom backend hook or a host import.
const forbiddenExports = exportNames.filter((n) => n.includes('__getrandom_v03_custom'));
const forbiddenImports = importModules.filter((m) => m === 'e2ee_host');

// Count every Web Crypto call so the randomness source is observable.
let rngCalls = 0;
let rngBytes = 0;
const original = globalThis.crypto.getRandomValues.bind(globalThis.crypto);
globalThis.crypto.getRandomValues = (view) => {
  rngCalls++;
  rngBytes += view.length ?? view.byteLength ?? 0;
  return original(view);
};

const mod = await import(new URL('file://' + path.resolve(jsPath)));
await mod.default({ module_or_path: wasmBytes });
const result = mod.probe_libsignal_roundtrip();

const ok = result === 0
  && forbiddenExports.length === 0
  && forbiddenImports.length === 0
  && randomImports.length > 0
  && rngCalls > 0;

console.log(JSON.stringify({
  result,
  rngCalls,
  rngBytes,
  importModules,
  randomImports,
  forbiddenExports,
  forbiddenImports,
  ok,
  status: ok ? 'LIBSIGNAL_WASM_JS_OK' : 'LIBSIGNAL_WASM_JS_FAIL',
}));
if (!ok) process.exitCode = 1;
