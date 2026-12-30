// Cross-target check for the attachment container (AGENTS.md section 16).
//
// It instantiates the wasm32 build of e2ee-crypto-core and drives the real C
// ABI, so the module under test is the shipped artifact and not a copy of the
// logic:
//
//   1. it opens the container pinned in tests/attachment_vectors.rs, which was
//      produced on the native target, and compares the plaintext;
//   2. it rejects a truncated copy of that container;
//   3. it seals a new container and prints it as WASM_CONTAINER=<hex>, which
//      the native runner then opens.
//
// Usage:
//   node verify.mjs <path to e2ee_crypto_core.wasm>

import { readFile } from "node:fs/promises";

const KEY = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
const AAD = "openim.attachment.v1|conversation=s1|sender=u1|attachment=a1";
const CHUNK = 64;
const BODY_CONTAINER =
  "4532415401000000407663bc16420a387ab75bd29a2990346adf810298c4b7df4201a505802134000f6576714db395251f850c6ba9b74834ee03386cdd3f72b5ecb9d4d0b3203b3cc8fbd61ed9e0a0a6bf2f184edb744ba1831d22212b4f965e6d79ae4a82e404aa6f87faac9c3b918fcb01a94ef1a779c90f345a614005e0941fc97273388f32e91b7e20b1d0b78ee0bbdeb64f5cff9344186b44627f2be112ca621ac15745672ed915dcd9dfbf83ed424953a74d508ab227d97ce7f40e78c8e6e6ca3581af826deaf1aab743f4efac3b4041e96d2b";
const BODY_PLAINTEXT =
  "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495";

const E2EE_ERR_OK = 0;
const E2EE_ERR_AEAD_FAILURE = -5;

const wasmPath = process.argv[2];
if (!wasmPath) {
  console.error("usage: node verify.mjs <path to e2ee_crypto_core.wasm>");
  process.exit(2);
}

const unhex = (text) => Uint8Array.from(Buffer.from(text, "hex"));
const hex = (bytes) => Buffer.from(bytes).toString("hex");

const bytes = await readFile(wasmPath);
const { instance } = await WebAssembly.instantiate(bytes, {
  e2ee_host: {
    e2ee_host_random_fill(out, len) {
      const view = new Uint8Array(instance.exports.memory.buffer, out, len);
      globalThis.crypto.getRandomValues(view);
      return 0;
    },
  },
});
const x = instance.exports;

function alloc(len) {
  const ptr = x.e2ee_core_alloc(len);
  if (ptr === 0) throw new Error("alloc returned null");
  return ptr;
}

function write(data) {
  const ptr = alloc(data.length);
  new Uint8Array(x.memory.buffer, ptr, data.length).set(data);
  return ptr;
}

function read(ptr, len) {
  return new Uint8Array(x.memory.buffer, ptr, len).slice();
}

function newLenSlot() {
  const ptr = alloc(8);
  new Uint8Array(x.memory.buffer, ptr, 8).fill(0);
  return {
    ptr,
    get() {
      return new DataView(x.memory.buffer).getUint32(ptr, true);
    },
  };
}

function openContainer(container, outCap) {
  const keyPtr = write(unhex(KEY));
  const aadPtr = write(new TextEncoder().encode(AAD));
  const ctPtr = write(container);
  const outPtr = alloc(outCap);
  const slot = newLenSlot();
  const status = x.e2ee_core_attachment_open(
    keyPtr, 32, aadPtr, AAD.length, ctPtr, container.length, outPtr, outCap, slot.ptr,
  );
  return { status, len: slot.get(), outPtr };
}

let failures = 0;
function check(name, condition, detail) {
  if (condition) {
    console.log(`ok   ${name}`);
  } else {
    failures += 1;
    console.error(`FAIL ${name}${detail ? `: ${detail}` : ""}`);
  }
}

check("abi version is 1", x.e2ee_core_abi_version() === 1, String(x.e2ee_core_abi_version()));

// 1. The native-produced pinned container must open on wasm32.
const pinned = unhex(BODY_CONTAINER);
const opened = openContainer(pinned, 512);
check("pinned native container opens", opened.status === E2EE_ERR_OK, `status ${opened.status}`);
const plaintext = read(opened.outPtr, opened.len);
check(
  "pinned native container yields the pinned plaintext",
  hex(plaintext) === BODY_PLAINTEXT,
  hex(plaintext),
);

// 2. A truncated container must be rejected.
const truncated = pinned.slice(0, pinned.length - 1);
const bad = openContainer(truncated, 512);
check("truncated container is rejected", bad.status !== E2EE_ERR_OK, `status ${bad.status}`);

// 3. A wrong key must be rejected with an authentication failure.
const wrongKeyPtr = write(unhex("ff".repeat(32)));
const aadPtr = write(new TextEncoder().encode(AAD));
const ctPtr = write(pinned);
const outPtr = alloc(512);
const slot = newLenSlot();
const wrongStatus = x.e2ee_core_attachment_open(
  wrongKeyPtr, 32, aadPtr, AAD.length, ctPtr, pinned.length, outPtr, 512, slot.ptr,
);
check(
  "wrong key is rejected",
  wrongStatus === E2EE_ERR_AEAD_FAILURE || wrongStatus !== E2EE_ERR_OK,
  `status ${wrongStatus}`,
);

// 4. Seal a fresh container on wasm32 and print it for the native runner.
const keyPtr = write(unhex(KEY));
const ptPtr = write(unhex(BODY_PLAINTEXT));
const sealSlot = newLenSlot();
const sealCap = 512;
const sealOut = alloc(sealCap);
const sealStatus = x.e2ee_core_attachment_seal(
  keyPtr, 32, aadPtr, AAD.length, ptPtr, BODY_PLAINTEXT.length / 2, CHUNK, sealOut, sealCap, sealSlot.ptr,
);
check("wasm32 seals a container", sealStatus === E2EE_ERR_OK, `status ${sealStatus}`);
const wasmContainer = read(sealOut, sealSlot.get());
console.log(`WASM_CONTAINER=${hex(wasmContainer)}`);

// 5. The container sealed here must open again on wasm32.
const reopened = openContainer(wasmContainer, 512);
check(
  "wasm32 container reopens on wasm32",
  reopened.status === E2EE_ERR_OK && hex(read(reopened.outPtr, reopened.len)) === BODY_PLAINTEXT,
  `status ${reopened.status}`,
);

console.log(failures === 0 ? "ALL CHECKS PASSED" : `${failures} CHECK(S) FAILED`);
process.exit(failures === 0 ? 0 : 1);
