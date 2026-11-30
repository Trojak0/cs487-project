// npm run jev:baselines [-- --table=datasets/jev-rows.json --out=docs/jev-baselines.md]
// Pure: reads the committed training table, scores the baselines, writes the markdown. No sandbox, no network.
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { buildBaselines, renderBaselines } from '../src/jev/baselines.js';
import { loadTable } from '../src/jev/dataset.js';

const args = Object.fromEntries(process.argv.slice(2).map((a) => { const m = /^--([a-z]+)=(.+)$/.exec(a); return m ? [m[1], m[2]] : [a, true]; }));
const table = typeof args.table === 'string' ? args.table : 'datasets/jev-rows.json';
const out = typeof args.out === 'string' ? args.out : 'docs/jev-baselines.md';
try {
  const b = buildBaselines(loadTable(JSON.parse(readFileSync(table, 'utf8'))));
  mkdirSync(dirname(resolve(out)), { recursive: true });
  writeFileSync(out, renderBaselines(b));
  for (const m of ['prior', 'rules', 'placeholder']) console.log(`${m.padEnd(12)} log loss ${b.models[m].logLoss.toFixed(3)}  Brier ${b.models[m].brier.toFixed(3)}`);
  console.log(`wrote ${out}`);
} catch (e) {
  console.error(`jev:baselines: ${e.message}`);
  process.exit(1);
}
