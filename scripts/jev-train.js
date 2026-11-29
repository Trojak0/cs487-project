// Train Jev's weights from a JSONL dataset (format: src/jev/dataset.js).
//   npm run jev:train                                  datasets/jev/train.jsonl -> src/jev/weights.json
//   npm run jev:train -- --data=<file.jsonl> [--out=<weights.json>] [--id=<name>] [--date=YYYY-MM-DD]
//                        [--real]   set calibratedOnRealData: true. Use ONLY for rows produced by the eval
//                                   runner from labeled real samples (source 'eval'); refused otherwise.
//
// The same seed and the same rows give the same weights (see model.js). --date defaults to today and is the
// only field that changes between two identical runs.
import { writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { readJsonl } from '../src/jev/dataset.js';
import { DEFAULT_THRESHOLDS } from '../src/jev/thresholds.js';
import { trainJev } from '../src/jev/train.js';

const arg = (name, fallback) => process.argv.find((a) => a.startsWith(`--${name}=`))?.slice(name.length + 3) ?? fallback;
const data = arg('data', fileURLToPath(new URL('../datasets/jev/train.jsonl', import.meta.url)));
const out = arg('out', fileURLToPath(new URL('../src/jev/weights.json', import.meta.url)));
const real = process.argv.includes('--real');

const rows = readJsonl(data);
const sources = [...new Set(rows.map((r) => r.source))];
if (real && sources.some((s) => s !== 'eval')) {
  console.error(`--real refused: the data contains rows from ${sources.join(', ')}; only 'eval' rows (labeled real runs) count as real data`);
  process.exit(1);
}

const w = trainJev(rows);
const describe = Object.entries(w.bySource).map(([s, c]) => `${c.malicious + c.benign} ${s} (${c.malicious} malicious, ${c.benign} benign)`).join(' + ');
const weights = {
  id: arg('id', real ? 'jev-lr-real' : 'jev-lr-placeholder-v1'),
  trainedOn: describe,
  samples: w.samples,
  date: arg('date', new Date().toISOString().slice(0, 10)),
  calibratedOnRealData: real,
  card: real
    ? 'Fit on labeled real runs from the eval runner. See docs/live-runs/jev.md for the measured numbers.'
    : 'PLACEHOLDER. Fit on the repo fixtures (real sandbox runs) plus synthetic rows generated from written-down behavior profiles (src/jev/dataset.js). NOT evidence of real-world accuracy: the synthetic rows encode the author\'s assumptions, and the fixtures are four packages. While this flag is false, Jev may only agree with the rules or ask for MANUAL_REVIEW (src/jev/thresholds.js). Retrain on the eval runner\'s output before reporting numbers.',
  data,
  thresholds: { ...DEFAULT_THRESHOLDS },
  ...w,
};
// Paths in the file should not depend on whose machine trained it.
weights.data = weights.data.replace(fileURLToPath(new URL('..', import.meta.url)), '');
writeFileSync(out, JSON.stringify(weights, null, 2) + '\n');

console.log(`trained ${weights.id} on ${weights.trainedOn}`);
console.log(`  ${w.training.epochsRun} epochs, final loss ${w.training.finalLoss.toFixed(4)}; ${w.calibrationNote}`);
if (w.calibration) console.log(`  Platt a=${w.calibration.a.toFixed(3)} b=${w.calibration.b.toFixed(3)}`);
const top = Object.entries(w.weights).sort((a, b) => Math.abs(b[1]) - Math.abs(a[1])).slice(0, 10);
console.log('  largest weights:');
for (const [n, v] of top) console.log(`    ${v >= 0 ? '+' : ''}${v.toFixed(3)}  ${n}`);
console.log(`wrote ${out}`);
