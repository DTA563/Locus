import fs from 'node:fs';
import {
  compileCircuit,
  compileFromMemory,
  createBbApi,
  generateProof,
  verifyProofArtifact,
  Noir,
} from './lib.mjs';

function readStdinUtf8() {
  return fs.readFileSync(0, 'utf8');
}

async function main() {
  const [, , cmd, arg1, arg2, arg3] = process.argv;

  if (cmd === 'prove') {
    if (!arg1) {
      throw new Error('Usage: prove <geo_radius|pixel_edit> [input.json|-] [output.json|-]');
    }
    const writeToStdout = !arg3 || arg3 === '-';
    const realStdoutWrite = process.stdout.write.bind(process.stdout);
    const origLog = console.log;
    if (writeToStdout) {
      // Keep stdout strictly pure JSON; route noir_wasm/bb.js logs to stderr.
      console.log = (...args) => console.error(...args);
      process.stdout.write = process.stderr.write.bind(process.stderr);
    }
    const inputRaw = !arg2 || arg2 === '-' ? readStdinUtf8() : fs.readFileSync(arg2, 'utf8');
    const inputs = JSON.parse(inputRaw);
    const program = await compileCircuit(arg1);
    const api = await createBbApi();
    let outputJson;
    try {
      const artifact = await generateProof(program, inputs, api);
      outputJson = JSON.stringify(artifact, null, 2);
    } finally {
      await api.destroy();
      if (writeToStdout) {
        console.log = origLog;
        process.stdout.write = realStdoutWrite;
      }
    }
    if (writeToStdout) {
      realStdoutWrite(outputJson);
    } else {
      fs.writeFileSync(arg3, outputJson);
    }
    return;
  }

  if (cmd === 'verify') {
    if (!arg1) {
      throw new Error('Usage: verify <geo_radius|pixel_edit> [proof.json|-]');
    }
    const proofRaw = !arg2 || arg2 === '-' ? readStdinUtf8() : fs.readFileSync(arg2, 'utf8');
    const artifact = JSON.parse(proofRaw);
    const api = await createBbApi();
    try {
      const ok = await verifyProofArtifact(arg1, artifact, api);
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
