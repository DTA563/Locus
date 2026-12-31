import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { Barretenberg, BackendType, UltraHonkVerifierBackend } from '@aztec/bb.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const APP_ROOT = path.resolve(__dirname, '..');
const REPO_ROOT = path.resolve(APP_ROOT, '..', '..');
const CRS_DIR = path.join(APP_ROOT, 'public', 'crs');
const FIXTURES_DIR = path.join(REPO_ROOT, 'fixtures', 'adversarial');

const PINNED_GEO_VK_SHA256 =
  '0aad1c101f3c31a7f5ad56865b60fdd1fdf8d5d272cf7e698e20b6f9d7d63feb';

function hexToBytes(hex) {
  return new Uint8Array(Buffer.from(hex.trim().replace(/^0x/i, ''), 'hex'));
}

function sha256Hex(bytes) {
  return crypto.createHash('sha256').update(bytes).digest('hex');
}

async function main() {
  // Hard zero-telemetry guard: throw on ANY outbound HTTP(S) fetch.
  const origFetch = globalThis.fetch;
  let outboundAttempts = 0;
  globalThis.fetch = async (input, init) => {
    const url = typeof input === 'string' ? input : input?.url || '';
    if (/^https?:\/\//i.test(url)) {
      outboundAttempts += 1;
      throw new Error(`Blocked outbound network fetch: ${url}`);
    }
    return origFetch(input, init);
  };

  for (const required of ['bn254_g1_compressed.dat', 'bn254_g2.dat', 'grumpkin_g1_v2.flat.dat']) {
    const p = path.join(CRS_DIR, required);
    if (!fs.existsSync(p)) {
      throw new Error(`Missing local CRS asset: ${p}`);
    }
  }

  const g1 = new Uint8Array(fs.readFileSync(path.join(CRS_DIR, 'bn254_g1_compressed.dat')));
  const g2 = new Uint8Array(fs.readFileSync(path.join(CRS_DIR, 'bn254_g2.dat')));
  const grumpkin = new Uint8Array(fs.readFileSync(path.join(CRS_DIR, 'grumpkin_g1_v2.flat.dat')));

  const api = await Barretenberg.new({
    threads: 1,
    backend: BackendType.Wasm,
    skipSrsInit: true,
  });

  try {
    await api.srsInitSrs({
      pointsBuf: g1,
      numPoints: Math.floor(g1.byteLength / 32),
      g2Point: g2,
    });
    await api.srsInitGrumpkinSrs({
      pointsBuf: grumpkin,
      numPoints: Math.floor(grumpkin.byteLength / 64),
    });

    const sidecarPath = path.join(FIXTURES_DIR, 'valid_radius_inside.locus.proof');
    const photoPath = path.join(FIXTURES_DIR, 'valid_radius_inside.jpg');
    const sidecar = JSON.parse(fs.readFileSync(sidecarPath, 'utf8'));
    const photoBytes = fs.readFileSync(photoPath);

    const imgSha = sha256Hex(photoBytes);
    if (imgSha !== sidecar.original_image_sha256.toLowerCase()) {
      throw new Error('Sidecar SHA-256 mismatch');
    }

    const geo = sidecar.geo_radius_proof;
    const vkBytes = hexToBytes(geo.vk_hex);
    const vkSha = sha256Hex(vkBytes);
    if (vkSha !== PINNED_GEO_VK_SHA256) {
      throw new Error(`Pinned VK mismatch: got ${vkSha}`);
    }

    const verifier = new UltraHonkVerifierBackend(api);
    const proofBytes = hexToBytes(geo.proof_hex);
    const t0 = performance.now();
    const ok = await verifier.verifyProof({
      proof: proofBytes,
      publicInputs: geo.public_inputs,
      verificationKey: vkBytes,
    });
    const elapsed = (performance.now() - t0).toFixed(1);
    if (!ok) {
      throw new Error('Expected valid_radius_inside.locus.proof UltraHonk proof to verify');
    }
    console.log(`PASS valid_radius_inside.locus.proof UltraHonk (${elapsed} ms, 0 outbound)`);

    // Negative test: flip 1 byte in proof and confirm fail-closed rejection.
    const badProof = new Uint8Array(proofBytes);
    badProof[16] ^= 0xff;
    let badOk = true;
    try {
      badOk = await verifier.verifyProof({
        proof: badProof,
        publicInputs: geo.public_inputs,
        verificationKey: vkBytes,
      });
    } catch {
      badOk = false;
    }
    if (badOk) {
      throw new Error('Forged proof bytes MUST fail closed');
    }
    console.log('PASS forged proof bytes rejected fail-closed (0 outbound)');

    if (outboundAttempts !== 0) {
      throw new Error(`Detected ${outboundAttempts} outbound fetch attempts`);
    }
    console.log('PASS zero outbound network requests verified');
  } finally {
    await api.destroy();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
