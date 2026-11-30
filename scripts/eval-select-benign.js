// npm run eval:select-benign [-- --candidates=datasets/benign-candidates.json --out=datasets/benign-draw.json --seed=... --plain=13 --force]
// Pure: reads the frozen candidates file, writes the draw. No network.
import { readFileSync } from 'node:fs';
import { buildBenignDraw } from '../src/eval/select-benign.js';
import { writeCandidatesFile } from '../src/eval/benign-resolve.js';

const o = { candidates: 'datasets/benign-candidates.json', out: 'datasets/benign-draw.json', seed: 'taster-benign-2026-11', plain: 13, force: false };
for (const a of process.argv.slice(2)) {
  const m = /^--(candidates|out|seed|plain)=(.+)$/.exec(a);
  if (m) o[m[1]] = m[1] === 'plain' ? Number(m[2]) : m[2];
  else if (a === '--force') o.force = true;
  else { console.error(`eval:select-benign: unknown option ${a}`); process.exit(2); }
}
if (!Number.isInteger(o.plain) || o.plain < 0) { console.error('eval:select-benign: --plain must be a whole number'); process.exit(2); }

try {
  const draw = buildBenignDraw(JSON.parse(readFileSync(o.candidates, 'utf8')), { seed: o.seed, plain: o.plain });
  writeCandidatesFile(o.out, draw, { force: o.force }); // same write-beside-then-rename, refuses to overwrite without --force
  console.log(`wrote ${draw.samples.length} samples to ${o.out} (${draw.quotas.popular_install_script} install-script census + ${draw.quotas.popular_no_script} seeded, seed "${o.seed}")`);
  for (const s of draw.samples) console.log(`  ${s.subtype === 'popular_install_script' ? 'S' : ' '} ${s.id}`);
} catch (e) {
  console.error(`eval:select-benign: ${e.message}`);
  process.exit(1);
}
