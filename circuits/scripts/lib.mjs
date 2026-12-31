import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { compile } from '@noir-lang/noir_wasm';
import { Noir } from '@noir-lang/noir_js';
import { Barretenberg, BackendType, UltraHonkBackend } from '@aztec/bb.js';

const require = createRequire(import.meta.url);
const nodePath = require('path');

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
export const CIRCUITS_ROOT = path.resolve(__dirname, '..');
export const TARGET_DIR = path.join(CIRCUITS_ROOT, 'target');
export const CRS_DIR = path.join(TARGET_DIR, 'crs');
export const PINNED_VKS_PATH = path.join(__dirname, 'pinned-vks.json');
export const PINNED_VKS = JSON.parse(fs.readFileSync(PINNED_VKS_PATH, 'utf8'));

function normalizeHex(hexStr) {
  if (typeof hexStr !== 'string') return null;
  const cleaned = hexStr.trim().toLowerCase().replace(/^0x/, '');
  if (cleaned.length === 0 || cleaned.length % 2 !== 0 || !/^[0-9a-f]+$/.test(cleaned)) {
    return null;
  }
  return cleaned;
}

export function getPinnedVkHex(circuitName) {
  if (!Object.prototype.hasOwnProperty.call(PINNED_VKS, circuitName)) {
    return null;
  }
  return normalizeHex(PINNED_VKS[circuitName].vk_hex);
}

function normalizeVirtualPath(p) {
  let s = String(p).replaceAll('\\', '/');
  s = path.posix.normalize(s);
  if (!s.startsWith('/')) {
    s = '/' + s;
  }
  return s;
}

/**
 * Compiles an in-memory Noir project with a normalized POSIX virtual
 * filesystem. Temporarily normalizes path.join to POSIX inside compile() to
 * work around an upstream @noir-lang/noir_wasm v1.1.0 Windows separator bug
 * where getEntryPointPath() produces backslashes while getSources() uses
 * forward slashes.
 */
export async function compileFromMemory(files) {
  const store = new Map();
  const encoder = new TextEncoder();
  const decoder = new TextDecoder();

  for (const [k, v] of Object.entries(files)) {
    const key = normalizeVirtualPath(k);
    store.set(key, typeof v === 'string' ? encoder.encode(v) : new Uint8Array(v));
  }

  const fm = {
    getDataDir: () => '/',
    hasFileSync: (p) => store.has(normalizeVirtualPath(p)),
    readFile: async (p, encoding) => {
      const key = normalizeVirtualPath(p);
      const data = store.get(key);
      if (!data) {
        const err = new Error(`ENOENT: no such file ${key}`);
        err.code = 'ENOENT';
        throw err;
      }
      if (!encoding) {
        return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
      }
      return decoder.decode(data);
    },
    writeFile: async (p, stream) => {
      const reader = stream.getReader();
      const chunks = [];
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        chunks.push(value);
      }
      const out = new Uint8Array(chunks.reduce((acc, c) => acc + c.length, 0));
      let offset = 0;
      for (const c of chunks) {
        out.set(c, offset);
        offset += c.length;
      }
      store.set(normalizeVirtualPath(p), out);
    },
    moveFile: async (oldP, newP) => {
      const ok = normalizeVirtualPath(oldP);
      const nk = normalizeVirtualPath(newP);
      const data = store.get(ok);
      if (!data) throw new Error(`ENOENT: ${ok}`);
      store.set(nk, data);
      store.delete(ok);
    },
    readdir: async (dir, options) => {
      const prefix = normalizeVirtualPath(dir).replace(/\/$/, '') + '/';
      const results = new Set();
      for (const key of store.keys()) {
        if (!key.startsWith(prefix)) continue;
        if (options?.recursive) {
          results.add(key);
        } else {
          const rest = key.slice(prefix.length);
          const first = rest.split('/')[0];
          if (first) results.add(first);
        }
      }
      return Array.from(results);
    },
  };

  const origJoin = nodePath.join;
  const origResolve = nodePath.resolve;
  nodePath.join = nodePath.posix.join;
  nodePath.resolve = nodePath.posix.resolve;
  try {
    const compiled = await compile(fm);
    return compiled.program;
  } finally {
    nodePath.join = origJoin;
    nodePath.resolve = origResolve;
  }
}

/**
 * Compiles a Noir circuit directory using @noir-lang/noir_wasm and caches its
 * artifact JSON under circuits/target/<name>.json.
 */
export async function compileCircuit(name, force = false) {
  fs.mkdirSync(TARGET_DIR, { recursive: true });
  const cachePath = path.join(TARGET_DIR, `${name}.json`);
  const circuitDir = path.join(CIRCUITS_ROOT, name);
  const srcPath = path.join(circuitDir, 'src', 'main.nr');
  const tomlPath = path.join(circuitDir, 'Nargo.toml');

  if (!force && fs.existsSync(cachePath)) {
    const cacheMtime = fs.statSync(cachePath).mtimeMs;
    const srcMtime = fs.statSync(srcPath).mtimeMs;
    const tomlMtime = fs.statSync(tomlPath).mtimeMs;
    if (cacheMtime >= srcMtime && cacheMtime >= tomlMtime) {
      return JSON.parse(fs.readFileSync(cachePath, 'utf8'));
    }
  }

  const program = await compileFromMemory({
    './Nargo.toml': fs.readFileSync(tomlPath, 'utf8'),
    './src/main.nr': fs.readFileSync(srcPath, 'utf8'),
  });
  fs.writeFileSync(cachePath, JSON.stringify(program));
  return program;
}

/**
 * Creates a single-threaded WASM Barretenberg instance suitable for Windows.
 */
export async function createBbApi() {
  fs.mkdirSync(CRS_DIR, { recursive: true });
  return Barretenberg.new({
    threads: 1,
    backend: BackendType.Wasm,
    crsPath: CRS_DIR,
  });
}

export async function generateProof(program, inputs, api) {
  const noir = new Noir(program);
  const { witness } = await noir.execute(inputs);
  const backend = new UltraHonkBackend(program.bytecode, api);
  const proofData = await backend.generateProof(witness);
  const vk = await backend.getVerificationKey();
  return {
    proof_hex: Buffer.from(proofData.proof).toString('hex'),
    public_inputs: proofData.publicInputs,
    vk_hex: Buffer.from(vk).toString('hex'),
  };
}

export async function verifyProofArtifact(circuitName, artifact, api) {
  const pinnedVkHex = getPinnedVkHex(circuitName);
  if (!pinnedVkHex) {
    return false;
  }
  const suppliedVkHex = normalizeHex(artifact?.vk_hex);
  if (!suppliedVkHex) {
    return false;
  }
  const pinnedBuf = Buffer.from(pinnedVkHex, 'hex');
  const suppliedBuf = Buffer.from(suppliedVkHex, 'hex');
  if (pinnedBuf.length !== suppliedBuf.length || !crypto.timingSafeEqual(pinnedBuf, suppliedBuf)) {
    return false;
  }
  const proofHex = normalizeHex(artifact?.proof_hex);
  if (!proofHex || !Array.isArray(artifact?.public_inputs)) {
    return false;
  }

  const { UltraHonkVerifierBackend } = await import('@aztec/bb.js');
  const verifier = new UltraHonkVerifierBackend(api);
  try {
    return await verifier.verifyProof({
      proof: new Uint8Array(Buffer.from(proofHex, 'hex')),
      publicInputs: artifact.public_inputs,
      verificationKey: new Uint8Array(pinnedBuf),
    });
  } catch {
    // Non-canonical field elements or malformed proofs must fail closed.
    return false;
  }
}

export function encodeGeoRaw(bx, by, bz, t, saltBytes) {
  const buf = Buffer.alloc(64);
  buf.writeBigUInt64BE(BigInt(bx), 0);
  buf.writeBigUInt64BE(BigInt(by), 8);
  buf.writeBigUInt64BE(BigInt(bz), 16);
  buf.writeBigUInt64BE(BigInt(t), 24);
  Buffer.from(saltBytes).copy(buf, 32);
  return buf;
}

export function sha256Bytes(buf) {
  return Array.from(crypto.createHash('sha256').update(buf).digest());
}

export function bytesToHex(bytes) {
  return Buffer.from(bytes).toString('hex');
}

export { Noir, UltraHonkBackend };
