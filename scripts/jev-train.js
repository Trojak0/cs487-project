// npm run jev:train [-- --table=datasets/jev-rows.json --out=docs/jev-training-result.md --perms=200]
// Pure and slow (about 10 minutes at 200 shuffles): trains the primary and diagnostic Jev models with leave-one-out on the
// committed training table, runs the label-shuffle check, evaluates the four criteria and writes the markdown.
// The plan was fixed before this ran: docs/design-jev-training.md. No sandbox, no network.
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { buildBaselines } from '../src/jev/baselines.js';
import { permutationStats } from '../src/jev/criteria.js';
import { loadTable } from '../src/jev/dataset.js';
import { DIAGNOSTIC, PRIMARY, looPredict, selectColumns } from '../src/jev/train.js';
import { buildTrainingResult, renderTrainingResult } from '../src/jev/training-report.js';

const args = Object.fromEntries(process.argv.slice(2).map((a) => { const m = /^--([a-z]+)=(.+)$/.exec(a); return m ? [m[1], m[2]] : [a, true]; }));
const table = typeof args.table === 'string' ? args.table : 'datasets/jev-rows.json';
const out = typeof args.out === 'string' ? args.out : 'docs/jev-training-result.md';
const runs = args.perms ? Number(args.perms) : 200;
if (!Number.isInteger(runs) || runs < 1) { console.error('jev:train: --perms must be a positive integer'); process.exit(2); }
try {
  const data = loadTable(JSON.parse(readFileSync(table, 'utf8')));
  const baselines = buildBaselines(data);
  const fit = (pattern) => {
    const cols = selectColumns(data.featureNames, data.rows, pattern);
    return { cols, names: cols.map((i) => data.featureNames[i]), ...looPredict(data.rows, cols) };
  };
  const primary = fit(PRIMARY);
  const diagnostic = fit(DIAGNOSTIC);
  console.log(`primary: ${primary.cols.length} features, diagnostic: ${diagnostic.cols.length}; running ${runs} label shuffles...`);
  const shuffled = permutationStats(data.rows, primary.cols, { runs });
  const result = buildTrainingResult({ rows: data.rows, baselines, primary, diagnostic, shuffled, runs });
  mkdirSync(dirname(resolve(out)), { recursive: true });
  writeFileSync(out, renderTrainingResult(result));
  const c = result.criteria;
  console.log(`log loss: primary ${result.primary.logLoss.toFixed(3)}, diagnostic ${result.diagnostic.logLoss.toFixed(3)} (prior ${c.c1.prior.toFixed(3)}, placeholder ${c.c1.placeholder.toFixed(3)})`);
  console.log(`criteria: 1 ${c.c1.pass ? 'pass' : 'FAIL'}, 2 ${c.c2.pass ? 'pass' : 'FAIL'}, 3 ${c.c3.pass ? 'pass' : 'FAIL'}, 4 ${c.c4.pass ? 'pass' : 'FAIL'} -> ${c.allPass ? 'ALL PASS' : 'not all four hold'}`);
  console.log(`wrote ${out}`);
} catch (e) {
  console.error(`jev:train: ${e.message}`);
  process.exit(1);
}
