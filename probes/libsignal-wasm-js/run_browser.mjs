// Serves ./static and ./pkg over localhost, launches real headless Chrome,
// waits for the DOM result, and prints it. No external npm dependencies.
import http from 'node:http';
import { readFile } from 'node:fs/promises';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const here = path.dirname(fileURLToPath(import.meta.url));
const chrome = process.env.CHROME_PATH ||
  'C:/Program Files/Google/Chrome/Application/chrome.exe';
const mime = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.wasm': 'application/wasm',
};

const server = http.createServer(async (req, res) => {
  try {
    const urlPath = new URL(req.url, 'http://127.0.0.1').pathname;
    const rel = urlPath === '/' ? 'index.html' : urlPath.replace(/^\/+/, '');
    let root;
    if (rel === 'index.html') root = path.join(here, 'static');
    else if (rel.startsWith('pkg/')) root = here;
    else { res.writeHead(404); res.end('not found'); return; }
    const file = path.join(root, rel);
    const data = await readFile(file);
    res.writeHead(200, {
      'Content-Type': mime[path.extname(file)] ?? 'application/octet-stream',
      'Cache-Control': 'no-store',
    });
    res.end(data);
  } catch (e) {
    res.writeHead(404);
    res.end('not found: ' + e.message);
  }
});

await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
const port = server.address().port;
const url = 'http://127.0.0.1:' + port + '/index.html';
console.log('SERVING ' + url);

const child = spawn(chrome, [
  '--headless=new',
  '--disable-gpu',
  '--no-sandbox',
  '--no-first-run',
  '--disable-extensions',
  '--virtual-time-budget=30000',
  '--dump-dom',
  url,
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
// A non-zero Chrome exit must fail the verification even when a result line was
// captured: the browser may have crashed or been killed after writing the DOM.
if (code !== 0) process.exitCode = 1;
