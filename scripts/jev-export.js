// npm run jev:export -- --malicious=<dir> --benign=<dir> [--out=datasets/jev-rows.json]
// Pure: reads the two no-llm results.json files and writes the small training table. No sandbox, no network.
// Run it on the VM (where results.json is), then commit the table: it holds ids, outcomes and numbers only.
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { exportTable } from '../src/jev/dataset.js';

const args = Object.fromEntries(process.argv.slice(2).map((a) => { const m = /^--([a-z]+)=(.+)$/.exec(a); return m ? [m[1], m[2]] : [a, true]; }));
const out = typeof args.out === 'string' ? args.out : 'datasets/jev-rows.json';
for (const k of ['malicious', 'benign']) {
  if (typeof args[k] !== 'string') { console.error(`jev:export: --${k}=<dir holding results.json> is required`); process.exit(2); }
}
const read = (dir, what) => {
  const f = join(resolve(dir), 'results.json');
  try { return JSON.parse(readFileSync(f, 'utf8')); } catch (e) { console.error(`jev:export: cannot read the ${what} results (${f}): ${e.message}`); process.exit(2); }
};
try {
  const t = exportTable({ malicious: read(args.malicious, 'malicious'), benign: read(args.benign, 'benign') });
  mkdirSync(dirname(resolve(out)), { recursive: true });
  writeFileSync(out, `${JSON.stringify(t, null, 1)}\n`);
  for (const w of t.warnings) console.log(`warning: ${w}`);
  const n = (l) => t.rows.filter((r) => r.label === l).length;
  console.log(`rows: ${t.rows.length} (malicious ${n('malicious')}, benign ${n('benign')}); excluded ${t.excluded.length} (could not run)`);
  console.log(`wrote ${out}`);
} catch (e) {
  console.error(`jev:export: ${e.message}`);
  process.exit(1);
}
