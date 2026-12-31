// Serves the libsignal wasm probe and runs it in real headless Chrome.
import http from 'node:http';
import { readFile } from 'node:fs/promises';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const here = path.dirname(fileURLToPath(import.meta.url));
const chrome = process.env.CHROME_PATH ||
  'C:/Program Files/Google/Chrome/Application/chrome.exe';
const wasmFile = path.join(
  here, 'target', 'wasm32-unknown-unknown', 'release', 'libsignal_wasm_probe.wasm'
);
const htmlFile = path.join(here, 'static', 'index.html');

const server = http.createServer(async (req, res) => {
  try {
    const urlPath = new URL(req.url, 'http://127.0.0.1').pathname;
    if (urlPath === '/' || urlPath === '/index.html') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end(await readFile(htmlFile));
    } else if (urlPath === '/libsignal_wasm_probe.wasm') {
      res.writeHead(200, { 'Content-Type': 'application/wasm', 'Cache-Control': 'no-store' });
      res.end(await readFile(wasmFile));
    } else {
      res.writeHead(404);
      res.end('not found');
    }
  } catch (e) {
    res.writeHead(500);
    res.end('error: ' + e.message);
  }
});
await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
const url = 'http://127.0.0.1:' + server.address().port + '/index.html';
console.log('SERVING ' + url);
const child = spawn(chrome, [
  '--headless=new', '--disable-gpu', '--no-sandbox', '--no-first-run',
  '--disable-extensions', '--virtual-time-budget=30000', '--dump-dom', url,
], { stdio: ['ignore', 'pipe', 'pipe'] });
let out = '';
let err = '';
child.stdout.on('data', (d) => { out += d.toString(); });
child.stderr.on('data', (d) => { err += d.toString(); });
const code = await new Promise((resolve) => child.on('close', resolve));
server.close();
const match = out.match(/(BROWSER_(?:RESULT|ERROR):[^<]*)/);
console.log('CHROME_EXIT=' + code);
if (match) console.log(match[1]);
else {
  console.log('NO_BROWSER_RESULT');
  console.log('STDOUT_TAIL:', out.slice(-1500));
  console.log('STDERR_TAIL:', err.slice(-2000));
  process.exitCode = 1;
}
if (match && match[1].startsWith('BROWSER_ERROR')) process.exitCode = 1;
