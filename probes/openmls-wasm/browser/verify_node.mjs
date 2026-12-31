// Runs the wasm-bindgen module in Node (real WebAssembly + Web Crypto).
// Usage: node verify_node.mjs [path-to-generated-js]
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const here = path.dirname(fileURLToPath(import.meta.url));
const jsPath = process.argv[2] ?? path.join(here, 'pkg', 'openmls_browser_probe.js');

const mod = await import(new URL('file://' + path.resolve(jsPath)));
await mod.default({ module_or_path: await readFile(path.join(path.dirname(path.resolve(jsPath)), 'openmls_browser_probe_bg.wasm')) });
const result = mod.run_mls_roundtrip();
console.log('NODE_RESULT:', result);
