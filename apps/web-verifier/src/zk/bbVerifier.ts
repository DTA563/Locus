import { Barretenberg, BackendType, UltraHonkVerifierBackend } from '@aztec/bb.js';

export interface ZkTask {
  circuit: string;
  proof_hex: string;
  public_inputs: string[];
  vk_hex: string;
  vk_sha256: string;
}

function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim().replace(/^0x/i, '');
  if (clean.length === 0 || clean.length % 2 !== 0) {
    throw new Error('Invalid hex byte string length');
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    const byte = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    if (Number.isNaN(byte)) {
      throw new Error('Invalid hex character');
    }
    out[i] = byte;
  }
  return out;
}

async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const buf = new ArrayBuffer(bytes.byteLength);
  new Uint8Array(buf).set(bytes);
  const digest = await crypto.subtle.digest('SHA-256', buf);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

let cachedApi: Barretenberg | null = null;
let cachedCrsBaseUrl: string | null = null;

/**
 * Initializes a single-threaded WASM Barretenberg instance using ONLY local
 * same-origin CRS assets (skipSrsInit: true prevents CDN fetches).
 */
export async function getLocalBbApi(
  crsBaseUrl: string,
): Promise<{ api: Barretenberg; crsLoadMs: number | null }> {
  if (cachedApi && cachedCrsBaseUrl === crsBaseUrl) {
    return { api: cachedApi, crsLoadMs: null };
  }

  const start = performance.now();
  const api = await Barretenberg.new({
    threads: 1,
    backend: BackendType.Wasm,
    skipSrsInit: true,
  });

  // Load strictly from same-origin bundled CRS assets (zero outbound telemetry/CDN calls).
  const [g1Res, g2Res, grumpkinRes] = await Promise.all([
    fetch(`${crsBaseUrl}/bn254_g1_compressed.dat`, { cache: 'force-cache' }),
    fetch(`${crsBaseUrl}/bn254_g2.dat`, { cache: 'force-cache' }),
    fetch(`${crsBaseUrl}/grumpkin_g1_v2.flat.dat`, { cache: 'force-cache' }),
  ]);

  if (!g1Res.ok || !g2Res.ok || !grumpkinRes.ok) {
    await api.destroy().catch(() => {});
    throw new Error('Local BN254 CRS assets are missing or unreadable');
  }

  const [g1Buf, g2Buf, grumpkinBuf] = await Promise.all([
    g1Res.arrayBuffer(),
    g2Res.arrayBuffer(),
    grumpkinRes.arrayBuffer(),
  ]);

  const g1Bytes = new Uint8Array(g1Buf);
  const g2Bytes = new Uint8Array(g2Buf);
  const grumpkinBytes = new Uint8Array(grumpkinBuf);

  await api.srsInitSrs({
    pointsBuf: g1Bytes,
    numPoints: Math.floor(g1Bytes.byteLength / 32),
    g2Point: g2Bytes,
  });

  await api.srsInitGrumpkinSrs({
    pointsBuf: grumpkinBytes,
    numPoints: Math.floor(grumpkinBytes.byteLength / 64),
  });

  cachedApi = api;
  cachedCrsBaseUrl = crsBaseUrl;
  return { api, crsLoadMs: performance.now() - start };
}

/**
 * Verifies an UltraHonk proof strictly fail-closed.
 * Enforces pinned VK SHA-256 check prior to verification and catches all errors.
 */
export async function verifyUltraHonkTask(
  api: Barretenberg,
  task: ZkTask,
  pinnedVkSha256: string,
): Promise<{ valid: boolean; durationMs: number }> {
  const start = performance.now();
  try {
    const vkBytes = hexToBytes(task.vk_hex);
    const actualSha = await sha256Hex(vkBytes);
    if (actualSha.toLowerCase() !== pinnedVkSha256.toLowerCase()) {
      return { valid: false, durationMs: performance.now() - start };
    }
    const proofBytes = hexToBytes(task.proof_hex);
    const verifier = new UltraHonkVerifierBackend(api);
    const ok = await verifier.verifyProof({
      proof: proofBytes,
      publicInputs: task.public_inputs,
      verificationKey: vkBytes,
    });
    return { valid: ok === true, durationMs: performance.now() - start };
  } catch {
    // Non-canonical field elements, malformed proofs, or WASM errors MUST fail closed.
    return { valid: false, durationMs: performance.now() - start };
  }
}

export async function destroyLocalBbApi(): Promise<void> {
  if (cachedApi) {
    const api = cachedApi;
    cachedApi = null;
    cachedCrsBaseUrl = null;
    await api.destroy().catch(() => {});
  }
}
