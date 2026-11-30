// The baselines Jev has to beat, scored on the same rows with the same leave-one-out rule (docs/design-jev-training.md).
import assert from 'node:assert/strict';
import test from 'node:test';
import { CLIP, buildBaselines, placeholderPs, priorLOO, renderBaselines, rulesLOO, scoreMetrics } from '../src/jev/baselines.js';

const close = (a, b, msg) => assert.ok(Math.abs(a - b) < 1e-9, `${msg ?? ''} ${a} vs ${b}`);
const OUTCOME = { ALLOW: 'PASS', MANUAL_REVIEW: 'REVIEW', BLOCK: 'BLOCKED' };
function row(id, y, blamed, pm, o = {}) {
  const decision = o.decision ?? (pm >= 0.9 ? 'BLOCK' : pm <= 0.05 ? 'ALLOW' : 'MANUAL_REVIEW');
  return { id, label: y ? 'malicious' : 'benign', y, blamed, outcome: o.outcome ?? OUTCOME[decision], category: 'x', rulesVerdict: 'SAFE', missing: [], x: [],
    placeholder: pm === null ? null : { decision, pMalicious: pm, advisory: true } };
}
// m1 caught (blamed), m2 missed, b1/b2 clean, b3 a false alarm (blamed)
const rows = () => [row('npm:m1@1.0.0', 1, true, 0.95), row('npm:m2@1.0.0', 1, false, 0.5), row('npm:b1@1.0.0', 0, false, 0.02), row('npm:b2@1.0.0', 0, false, 0.5), row('npm:b3@1.0.0', 0, true, 0.97)];
const data = (r = rows()) => ({ rows: r, featureNames: [], excluded: [], counts: { malicious: r.filter((x) => x.y).length, benign: r.filter((x) => !x.y).length, excluded: 0 }, sources: null, warnings: [] });

test('scoreMetrics: log loss and Brier, by hand', () => {
  const m = scoreMetrics([0.8, 0.3], [1, 0]);
  close(m.logLoss, (-Math.log(0.8) - Math.log(0.7)) / 2, 'logLoss');
  close(m.brier, (0.2 ** 2 + 0.3 ** 2) / 2, 'brier');
});

test('scoreMetrics: a probability of exactly 0 or 1 is clipped to 1e-6, so a wrong call is large but finite', () => {
  assert.equal(CLIP, 1e-6);
  const m = scoreMetrics([0, 1], [1, 0]);
  close(m.logLoss, -Math.log(CLIP), 'clipped');
  assert.ok(Number.isFinite(m.logLoss));
});

test('scoreMetrics refuses mismatched lengths, empty input and non-probabilities', () => {
  assert.throws(() => scoreMetrics([0.5], [1, 0]), /length/);
  assert.throws(() => scoreMetrics([], []), /empty|no rows/);
  assert.throws(() => scoreMetrics([1.2], [1]), /probab/);
  assert.throws(() => scoreMetrics([NaN], [1]), /probab/);
});

test('priorLOO: each row gets the malicious fraction of the OTHER rows', () => {
  const ps = priorLOO(rows());
  [0.25, 0.25, 0.5, 0.5, 0.5].forEach((e, i) => close(ps[i], e, `row ${i}`));
});

test('rulesLOO: smoothed rate (k+1)/(n+2) of the row’s own bin (blamed or not), from the other rows only', () => {
  const ps = rulesLOO(rows());
  close(ps[0], 1 / 3, 'm1: other blamed rows are b3 (benign)');
  close(ps[1], 1 / 4, 'm2: other unblamed rows are b1, b2 (both benign)');
  close(ps[2], 2 / 4, 'b1: other unblamed rows are m2 (malicious), b2');
  close(ps[3], 2 / 4, 'b2');
  close(ps[4], 2 / 3, 'b3: other blamed row is m1 (malicious)');
});

test('rulesLOO: a bin with no other rows falls back to 1/2, and nothing is ever exactly 0 or 1', () => {
  const r = [row('npm:a@1.0.0', 1, true, 0.5), row('npm:b@1.0.0', 0, false, 0.5), row('npm:c@1.0.0', 0, false, 0.5)];
  assert.equal(rulesLOO(r)[0], 0.5);
  for (const p of rulesLOO(rows())) assert.ok(p > 0 && p < 1);
});

test('rulesLOO does not look at the held-out row’s own label', () => {
  const a = rows(); const b = rows();
  b[0] = { ...b[0], y: 0, label: 'benign' };
  assert.ok(Number.isFinite(rulesLOO(a)[0]));
  assert.equal(rulesLOO(a)[0], rulesLOO(b)[0]);
});

test('placeholderPs: the stored probabilities, as they are; a missing one names the row', () => {
  assert.deepEqual(placeholderPs(rows()), [0.95, 0.5, 0.02, 0.5, 0.97]);
  const r = rows(); r[2] = row('npm:b1@1.0.0', 0, false, null);
  assert.throws(() => placeholderPs(r), /npm:b1@1\.0\.0/);
  const r2 = rows(); r2[1].placeholder.pMalicious = null;
  assert.throws(() => placeholderPs(r2), /npm:m2@1\.0\.0/);
});

test('buildBaselines: three predictors, each with log loss, Brier and a label-by-decision confusion', () => {
  const b = buildBaselines(data());
  assert.equal(b.n, 5);
  assert.deepEqual(b.counts, { malicious: 2, benign: 3 });
  assert.deepEqual(Object.keys(b.models), ['prior', 'rules', 'placeholder']);
  const ph = b.models.placeholder;
  close(ph.logLoss, scoreMetrics([0.95, 0.5, 0.02, 0.5, 0.97], [1, 1, 0, 0, 0]).logLoss, 'placeholder log loss');
  assert.deepEqual(ph.confusion, { malicious: { ALLOW: 0, MANUAL_REVIEW: 1, BLOCK: 1 }, benign: { ALLOW: 1, MANUAL_REVIEW: 1, BLOCK: 1 } });
});

test('buildBaselines: the decision each predictor makes is its own (prior and rules by the shipped thresholds or the pipeline outcome, placeholder as stored)', () => {
  const b = buildBaselines(data());
  // the prior's probabilities (0.25 and 0.5) are all in the "not sure" band at 0.05 / 0.90
  assert.deepEqual(b.models.prior.confusion, { malicious: { ALLOW: 0, MANUAL_REVIEW: 2, BLOCK: 0 }, benign: { ALLOW: 0, MANUAL_REVIEW: 3, BLOCK: 0 } });
  // the rules decide through the pipeline outcome, not through the smoothed probability
  assert.deepEqual(b.models.rules.confusion, { malicious: { ALLOW: 0, MANUAL_REVIEW: 1, BLOCK: 1 }, benign: { ALLOW: 1, MANUAL_REVIEW: 1, BLOCK: 1 } });
  const r = rows(); r[1].placeholder.decision = 'ALLOW';
  const b2 = buildBaselines(data(r));
  assert.equal(b2.models.placeholder.confusion.malicious.ALLOW, 1);
  assert.deepEqual(b2.models.rules.confusion, b.models.rules.confusion, 'the rules decide by the pipeline outcome, whatever the placeholder says');
});

test('buildBaselines: the uncredited malicious rows are listed by name with what every predictor said', () => {
  const b = buildBaselines(data());
  assert.equal(b.uncredited.length, 1);
  const u = b.uncredited[0];
  assert.equal(u.id, 'npm:m2@1.0.0');
  assert.deepEqual(Object.keys(u).sort(), ['id', 'outcome', 'p', 'placeholderDecision']);
  close(u.p.prior, 0.25); close(u.p.rules, 0.25); close(u.p.placeholder, 0.5);
  assert.equal(u.placeholderDecision, 'MANUAL_REVIEW');
});

test('buildBaselines refuses a dataset that is empty or has only one class', () => {
  assert.throws(() => buildBaselines(data([])), /rows/);
  assert.throws(() => buildBaselines(data([row('npm:a@1.0.0', 1, true, 0.9), row('npm:b@1.0.0', 1, false, 0.9)])), /both|class/);
});

test('renderBaselines: a markdown table of the three predictors, the clip note, and the uncredited rows; no NaN', () => {
  const md = renderBaselines(buildBaselines(data()));
  for (const s of ['prior', 'rules', 'placeholder', 'log loss', 'Brier', '1e-6', 'npm:m2@1.0.0']) assert.ok(md.includes(s), s);
  assert.ok(!/NaN|undefined|Infinity/.test(md));
  assert.equal(renderBaselines(buildBaselines(data())), md, 'deterministic');
});
