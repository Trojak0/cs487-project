import assert from 'node:assert/strict';
import test from 'node:test';
import { buildTrainingResult, renderTrainingResult } from '../src/jev/training-report.js';

const row = (id, y, blamed, outcome) => ({ id, y, blamed, outcome, label: y ? 'malicious' : 'benign', placeholder: { decision: 'ALLOW', pMalicious: 0.3 + (id.length % 7) / 100, advisory: true }, x: [y, 0] });
const rows = [row('npm:m1@1.0.0', 1, true, 'BLOCKED'), row('npm:u1@1.0.0', 1, false, 'PASS'), row('npm:u2@1.0.0', 1, false, 'PASS'), row('npm:c1@1.0.0', 0, false, 'PASS'), row('npm:c2@1.0.0', 0, false, 'PASS'), row('npm:f1@1.0.0', 0, true, 'BLOCKED')];
const baselines = { n: 6, counts: { malicious: 3, benign: 3 }, thresholds: { tAllow: 0.05, tBlock: 0.9 }, models: { prior: { logLoss: 0.7, brier: 0.25 }, rules: { logLoss: 0.66, brier: 0.23 }, placeholder: { logLoss: 0.4, brier: 0.1 } }, uncredited: [] };
const model = (ps, lambdas) => ({ cols: [0], names: ['install_a'], ps, lambdas });
const input = () => ({
  rows, baselines,
  primary: model([0.9, 0.3, 0.2, 0.01, 0.2, 0.6], [1, 1, 3, 3, 1, 1]),
  diagnostic: model([0.9, 0.5, 0.4, 0.1, 0.1, 0.3], [1, 1, 1, 1, 1, 1]),
  shuffled: [0, 0.5, 0, 0], runs: 4,
});

test('buildTrainingResult: evaluates the criteria for the primary model only; the diagnostic is reported and counted for nothing', () => {
  const r = buildTrainingResult(input());
  assert.ok('c1' in r.criteria && 'c4' in r.criteria && typeof r.criteria.allPass === 'boolean');
  assert.equal(r.criteria.c4.p, (1 + 1) / 5);                        // one shuffled T (0.5) is >= the real 0.5
  assert.ok(Number.isFinite(r.primary.logLoss) && Number.isFinite(r.diagnostic.logLoss));
  assert.equal(r.diagnostic.criteria, undefined);
  assert.equal(r.criteria.c1.logLoss, r.primary.logLoss);                // the criteria are about the primary model
  assert.equal(r.criteria.c3.rescued, r.primary.use.rescued);
  assert.notEqual(r.primary.use.rescued + r.primary.use.pushed, r.diagnostic.use.rescued + r.diagnostic.use.pushed);
  assert.equal(r.shuffle.atLeastReal, 1);                                 // a shuffled value equal to the real one counts
  assert.equal(r.uncredited[0].p.placeholder, rows[1].placeholder.pMalicious);
  assert.deepEqual(r.uncredited.map((u) => u.id), ['npm:u1@1.0.0', 'npm:u2@1.0.0']);
  assert.deepEqual(Object.keys(r.uncredited[0].p).sort(), ['diagnostic', 'placeholder', 'primary']);
});

test('renderTrainingResult: states each criterion with its numbers, the verdict, and the plan it follows; no NaN; deterministic', () => {
  const md = renderTrainingResult(buildTrainingResult(input()));
  for (const s of ['docs/design-jev-training.md', 'Criterion 1', 'Criterion 2', 'Criterion 3', 'Criterion 4', 'primary', 'diagnostic', 'npm:u1@1.0.0', 'prior', 'rules', 'placeholder']) assert.ok(md.includes(s), s);
  assert.ok(!/NaN|undefined|Infinity/.test(md));
  assert.match(md, /\*\*(PASS|FAIL)\*\*/);
  assert.match(md, /2 of 2 uncredited malicious rows moved out of ALLOW/);
  assert.match(md, /1 of 2 clean-pass benign rows pushed out of ALLOW/);
  assert.equal(renderTrainingResult(buildTrainingResult(input())), md);
});

test('renderTrainingResult says plainly what the verdict means for the advisory flag', () => {
  const r = buildTrainingResult(input());
  const md = renderTrainingResult(r);
  if (r.criteria.allPass) assert.match(md, /calibratedOnRealData/);
  else assert.match(md, /stays advisory/);
});
