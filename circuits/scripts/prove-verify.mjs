import fs from 'node:fs';
import {
  compileCircuit,
  compileFromMemory,
  createBbApi,
  generateProof,
  verifyProofArtifact,
  Noir,
} from './lib.mjs';

async function main() {
  const [, , cmd, arg1, arg2, arg3] = process.argv;

  if (cmd === 'prove') {
    if (!arg1 || !arg2 || !arg3) {
      throw new Error('Usage: prove <geo_radius|pixel_edit> <input.json> <output.json>');
    }
    const program = await compileCircuit(arg1);
    const inputs = JSON.parse(fs.readFileSync(arg2, 'utf8'));
    const api = await createBbApi();
    try {
      const artifact = await generateProof(program, inputs, api);
      fs.writeFileSync(arg3, JSON.stringify(artifact, null, 2));
    } finally {
      await api.destroy();
    }
    return;
  }

  if (cmd === 'verify') {
    if (!arg1 || !arg2) {
      throw new Error('Usage: verify <geo_radius|pixel_edit> <proof.json>');
    }
    const artifact = JSON.parse(fs.readFileSync(arg2, 'utf8'));
    const api = await createBbApi();
    try {
      const ok = await verifyProofArtifact(artifact, api);
      if (!ok) {
        console.error(`INVALID UltraHonk proof for ${arg1}`);
        process.exit(2);
      }
      console.log(`VALID UltraHonk proof for ${arg1}`);
    } finally {
      await api.destroy();
    }
    return;
  }

  if (cmd === 'hash-vector') {
    const program = await compileFromMemory({
      './Nargo.toml': `[package]\nname = "p2_vec"\ntype = "bin"\nauthors = ["Locus"]\ncompiler_version = ">=1.0.0"\n\n[dependencies]\n`,
      './src/main.nr': `fn main(a: Field, b: Field, c: Field, d: Field) -> pub [Field; 4] {\n    std::hash::poseidon2_permutation([a, b, c, d])\n}\n`,
    });
    const noir = new Noir(program);
    const r1 = await noir.execute({ a: '1', b: '2', c: '3', d: '4' });
    const r2 = await noir.execute({ a: '0', b: '0', c: '0', d: '0' });
    console.log(JSON.stringify({ v1234: r1.returnValue, v0000: r2.returnValue }, null, 2));
    return;
  }

  throw new Error('Usage: prove-verify.mjs <prove|verify|hash-vector> ...');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
