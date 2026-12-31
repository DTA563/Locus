import assert from 'node:assert/strict';
import {
  compileCircuit,
  compileFromMemory,
  createBbApi,
  generateProof,
  verifyProofArtifact,
  encodeGeoRaw,
  sha256Bytes,
  Noir,
} from './lib.mjs';

/**
 * Compiles an inline Noir program to compute a deterministic Poseidon2
 * golden test vector directly from Noir's std::hash::poseidon2_permutation.
 */
async function computeNoirPoseidon2Vector(inputs4) {
  const program = await compileFromMemory({
    './Nargo.toml': `[package]\nname = "p2_vec"\ntype = "bin"\nauthors = ["Locus"]\ncompiler_version = ">=1.0.0"\n\n[dependencies]\n`,
    './src/main.nr': `fn main(a: Field, b: Field, c: Field, d: Field) -> pub [Field; 4] {\n    std::hash::poseidon2_permutation([a, b, c, d])\n}\n`,
  });
  const noir = new Noir(program);
  const { returnValue } = await noir.execute({
    a: String(inputs4[0]),
    b: String(inputs4[1]),
    c: String(inputs4[2]),
    d: String(inputs4[3]),
  });
  return returnValue;
}

async function computePixelEditVectors() {
  const program = await compileFromMemory({
    './Nargo.toml': `[package]\nname = "pe_vec"\ntype = "bin"\nauthors = ["Locus"]\ncompiler_version = ">=1.0.0"\n\n[dependencies]\n`,
    './src/main.nr': `fn h4(a: Field, b: Field, c: Field, d: Field) -> Field {
    std::hash::poseidon2_permutation([a, b, c, d])[0]
}
fn merkle16(leaves: [Field; 16]) -> Field {
    let mut l1: [Field; 8] = [0; 8];
    for i in 0..8 { l1[i] = h4(leaves[i*2], leaves[i*2+1], 2, 0); }
    let mut l2: [Field; 4] = [0; 4];
    for i in 0..4 { l2[i] = h4(l1[i*2], l1[i*2+1], 2, 0); }
    let mut l3: [Field; 2] = [0; 2];
    for i in 0..2 { l3[i] = h4(l2[i*2], l2[i*2+1], 2, 0); }
    h4(l3[0], l3[1], 2, 0)
}
fn main(digests: [Field; 16], avg_rgb: [[u32; 3]; 16]) -> pub (Field, Field, [Field; 16]) {
    let mut leaves: [Field; 16] = [0; 16];
    for i in 0..16 {
        let rgb = (avg_rgb[i][0] as Field) * 65536 + (avg_rgb[i][1] as Field) * 256 + (avg_rgb[i][2] as Field);
        leaves[i] = h4(digests[i], rgb, 1, 0);
    }
    let orig_root = merkle16(leaves);
    let mut edit_leaves: [Field; 16] = [0; 16];
    edit_leaves[0] = leaves[5];
    let rgb6 = (avg_rgb[6][0] as Field) * 65536 + (avg_rgb[6][1] as Field) * 256 + (avg_rgb[6][2] as Field);
    edit_leaves[1] = h4(0, rgb6, 3, 0);
    edit_leaves[4] = leaves[9];
    edit_leaves[5] = leaves[10];
    let edit_root = merkle16(edit_leaves);
    (orig_root, edit_root, leaves)
}`,
  });
  const noir = new Noir(program);
  const digests = Array.from({ length: 16 }, (_, i) => String(i + 100));
  const avg_rgb = Array.from({ length: 16 }, (_, i) => [i * 16, i * 16, i * 16]);
  const { returnValue } = await noir.execute({ digests, avg_rgb });
  return { digests, avg_rgb, orig_root: returnValue[0], edit_root: returnValue[1], orig_leaves: returnValue[2] };
}

async function runTests() {
  console.log('[1/4] Compiling geo_radius and pixel_edit with noir_wasm...');
  const geoProgram = await compileCircuit('geo_radius', true);
  const pixelProgram = await compileCircuit('pixel_edit', true);
  console.log('  Compiled both circuits successfully.');

  console.log('[2/4] Testing geo_radius witness constraints (positive + negative)...');
  const salt = new Array(32).fill(7);
  const bxInside = 16354999;
  const bxBoundary = 16355000;
  const bxOutside = 16355001;
  const by = 10830000;
  const bz = 11000000;
  const t = 1798671600;
  const tMin = 1798670000;
  const tMax = 1798675000;
  const hashInside = sha256Bytes(encodeGeoRaw(bxInside, by, bz, t, salt));
  const hashBoundary = sha256Bytes(encodeGeoRaw(bxBoundary, by, bz, t, salt));
  const hashOutside = sha256Bytes(encodeGeoRaw(bxOutside, by, bz, t, salt));

  const geoNoir = new Noir(geoProgram);
  const geoInsideInput = {
    bx: String(bxInside),
    by: String(by),
    bz: String(bz),
    t: String(t),
    salt,
    expected_hash: hashInside,
    bx0: '16350000',
    by0: String(by),
    bz0: String(bz),
    radius_m: '5000',
    t_min: String(tMin),
    t_max: String(tMax),
  };

  await geoNoir.execute(geoInsideInput);
  await geoNoir.execute({
    ...geoInsideInput,
    bx: String(bxBoundary),
    expected_hash: hashBoundary,
  });

  await assert.rejects(
    () => geoNoir.execute({ ...geoInsideInput, bx: String(bxOutside), expected_hash: hashOutside }),
    'Expected outside radius (R + 1 m) to fail',
  );
  const badHash = [...hashInside];
  badHash[0] ^= 1;
  await assert.rejects(
    () => geoNoir.execute({ ...geoInsideInput, expected_hash: badHash }),
    'Expected mismatched SHA-256 hash H_a to fail',
  );
  const tBefore = tMin - 1;
  await assert.rejects(
    () => geoNoir.execute({
      ...geoInsideInput,
      t: String(tBefore),
      expected_hash: sha256Bytes(encodeGeoRaw(bxInside, by, bz, tBefore, salt)),
    }),
    'Expected timestamp before t_min to fail',
  );
  const tAfter = tMax + 1;
  await assert.rejects(
    () => geoNoir.execute({
      ...geoInsideInput,
      t: String(tAfter),
      expected_hash: sha256Bytes(encodeGeoRaw(bxInside, by, bz, tAfter, salt)),
    }),
    'Expected timestamp after t_max to fail',
  );
  const coordOverMax = 20_000_001;
  await assert.rejects(
    () => geoNoir.execute({
      ...geoInsideInput,
      bx: String(coordOverMax),
      expected_hash: sha256Bytes(encodeGeoRaw(coordOverMax, by, bz, t, salt)),
    }),
    'Expected bx > MAX_BIASED_COORD to fail',
  );
  await assert.rejects(
    () => geoNoir.execute({
      ...geoInsideInput,
      radius_m: '20000001',
    }),
    'Expected radius_m > MAX_RADIUS_M to fail',
  );
  console.log('  geo_radius witness tests passed (2 positive, 6 negative).');

  console.log('[3/4] Testing pixel_edit witness constraints (positive + negative)...');
  const pe = await computePixelEditVectors();
  const blurMask = new Array(16).fill(false);
  blurMask[1] = true;
  const pixelInput = {
    orig_leaves: pe.orig_leaves,
    orig_tile_digests: pe.digests,
    orig_avg_rgb: pe.avg_rgb,
    orig_root: pe.orig_root,
    edit_root: pe.edit_root,
    crop_x1: 1,
    crop_y1: 1,
    crop_x2: 3,
    crop_y2: 3,
    blur_mask: blurMask,
  };
  const pixelNoir = new Noir(pixelProgram);
  await pixelNoir.execute(pixelInput);

  await assert.rejects(
    () => pixelNoir.execute({ ...pixelInput, orig_root: '0x00' }),
    'Expected wrong orig_root to fail',
  );
  await assert.rejects(
    () => pixelNoir.execute({ ...pixelInput, edit_root: '0x00' }),
    'Expected wrong edit_root to fail',
  );
  const badMask = [...blurMask];
  badMask[1] = false;
  await assert.rejects(
    () => pixelNoir.execute({ ...pixelInput, blur_mask: badMask }),
    'Expected mismatched blur_mask to fail',
  );
  const outsideCropMask = [...blurMask];
  outsideCropMask[2] = true;
  await assert.rejects(
    () => pixelNoir.execute({ ...pixelInput, blur_mask: outsideCropMask }),
    'Expected blur_mask outside crop to fail',
  );
  await assert.rejects(
    () => pixelNoir.execute({ ...pixelInput, crop_x1: 2, crop_x2: 2 }),
    'Expected empty crop bounds to fail',
  );
  await assert.rejects(
    () => pixelNoir.execute({ ...pixelInput, crop_x2: 5 }),
    'Expected crop_x2 > 4 to fail',
  );
  const badRgb = pe.avg_rgb.map((rgb, i) => (i === 0 ? [256, 0, 0] : rgb));
  await assert.rejects(
    () => pixelNoir.execute({ ...pixelInput, orig_avg_rgb: badRgb }),
    'Expected RGB > 255 to fail',
  );
  console.log('  pixel_edit witness tests passed (1 positive, 7 negative).');

  console.log('[4/4] Generating and verifying real UltraHonk proofs via bb.js...');
  const api = await createBbApi();
  try {
    const geoProof = await generateProof(geoProgram, geoInsideInput, api);
    assert.equal(await verifyProofArtifact('geo_radius', geoProof, api), true, 'geo_radius proof must verify');
    const tamperedGeoBytes = Buffer.from(geoProof.proof_hex, 'hex');
    tamperedGeoBytes[0] ^= 0xff;
    assert.equal(
      await verifyProofArtifact('geo_radius', { ...geoProof, proof_hex: tamperedGeoBytes.toString('hex') }, api),
      false,
      'tampered geo_radius proof must fail verification',
    );
    const tamperedGeoVk = Buffer.from(geoProof.vk_hex, 'hex');
    tamperedGeoVk[0] ^= 0x01;
    assert.equal(
      await verifyProofArtifact('geo_radius', { ...geoProof, vk_hex: tamperedGeoVk.toString('hex') }, api),
      false,
      'tampered geo_radius VK must fail pinned VK check',
    );
    assert.equal(
      await verifyProofArtifact('unknown_circuit', geoProof, api),
      false,
      'unknown circuit name must fail pinned VK check',
    );
    console.log(`  geo_radius UltraHonk proof verified (${tamperedGeoBytes.length} bytes); tampered proof and VK rejected.`);

    const pixelProof = await generateProof(pixelProgram, pixelInput, api);
    assert.equal(await verifyProofArtifact('pixel_edit', pixelProof, api), true, 'pixel_edit proof must verify');
    const tamperedPixelBytes = Buffer.from(pixelProof.proof_hex, 'hex');
    tamperedPixelBytes[0] ^= 0xff;
    assert.equal(
      await verifyProofArtifact('pixel_edit', { ...pixelProof, proof_hex: tamperedPixelBytes.toString('hex') }, api),
      false,
      'tampered pixel_edit proof must fail verification',
    );
    assert.equal(
      await verifyProofArtifact('geo_radius', { ...geoProof, vk_hex: pixelProof.vk_hex }, api),
      false,
      'swapped VK (pixel_edit VK on geo_radius) must fail pinned VK check',
    );
    assert.equal(
      await verifyProofArtifact('pixel_edit', { ...pixelProof, vk_hex: geoProof.vk_hex }, api),
      false,
      'swapped VK (geo_radius VK on pixel_edit) must fail pinned VK check',
    );
    console.log(`  pixel_edit UltraHonk proof verified (${tamperedPixelBytes.length} bytes); tampered proof and swapped VK rejected.`);
  } finally {
    await api.destroy();
  }

  const p2Vec = await computeNoirPoseidon2Vector([1, 2, 3, 4]);
  console.log('  Poseidon2 golden vector [1,2,3,4]:', JSON.stringify(p2Vec));
  console.log('ALL NOIR CIRCUIT & ULTRAHONK TESTS PASSED.');
}

runTests().catch((err) => {
  console.error('CIRCUIT TEST FAILED:', err);
  process.exit(1);
});
