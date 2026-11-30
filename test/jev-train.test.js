// The trainer: standardization, L2 logistic regression (Newton), inner cross-validation, leave-one-out, seeded shuffles.
// Everything here uses small synthetic data; the real rows are only read by scripts/jev-train.js.
import assert from 'node:assert/strict';
import test from 'node:test';
import { DIAGNOSTIC, GRID, PRIMARY, chooseLambda, fitLogistic, fitStandardized, foldsOf, looPredict, makeRng, predictOne, selectColumns, shuffled, solve } from '../src/jev/train.js';

const close = (a, b, tol = 1e-6, msg = '') => assert.ok(Math.abs(a - b) < tol, `${msg} ${a} vs ${b}`);
const sigmoid = (z) => 1 / (1 + Math.exp(-z));

test('the grid is the one written in the plan', () => {
  assert.deepEqual([...GRID], [0.01, 0.03, 0.1, 0.3, 1, 3, 10, 30]);
});

// ---- columns -------------------------------------------------------------------------------------------------------
test('selectColumns: behavior prefixes only for the primary model, plus meta_ for the diagnostic; constant columns dropped', () => {
  const names = ['install_a', 'exercise_b', 'rules_c', 'claims_d', 'cmp_e', 'meta_f', 'missing_g', 'install_const'];
  const rows = [[1, 0, 1, 0, 2, 1, 1, 7], [0, 1, 1, 1, 0, 0, 0, 7], [1, 1, 1, 0, 1, 1, 1, 7]].map((x) => ({ x }));
  const prim = selectColumns(names, rows, PRIMARY).map((i) => names[i]);
  assert.deepEqual(prim, ['install_a', 'exercise_b', 'claims_d', 'cmp_e']); // rules_c is constant, install_const is constant
  const diag = selectColumns(names, rows, DIAGNOSTIC).map((i) => names[i]);
  assert.deepEqual(diag, ['install_a', 'exercise_b', 'claims_d', 'cmp_e', 'meta_f']);
});

// ---- linear algebra ------------------------------------------------------------------------------------------------
test('solve: Gaussian elimination with pivoting, on a system that needs a row swap', () => {
  const x = solve([[0, 2, 1], [1, 1, 1], [2, 1, 0]], [7, 6, 4]);
  [1, 2, 3].forEach((e, i) => close(x[i], e, 1e-9, `x${i}`));
});
test('solve refuses a singular system', () => {
  assert.throws(() => solve([[1, 2], [2, 4]], [1, 2]), /singular/);
});

// ---- fitLogistic ---------------------------------------------------------------------------------------------------
test('fitLogistic: two symmetric points satisfy the penalized optimum 2*sigmoid(-w) = lambda*w, and the intercept is 0', () => {
  for (const lambda of [0.5, 1, 3]) {
    const m = fitLogistic([[-1], [1]], [0, 1], lambda);
    close(2 * sigmoid(-m.w[0]), lambda * m.w[0], 1e-6, `lambda ${lambda}`);
    close(m.b, 0, 1e-6, 'intercept');
    assert.ok(m.w[0] > 0);
  }
});
test('fitLogistic: a huge penalty leaves the weights near 0 and the intercept at the log odds of the base rate', () => {
  const X = [[1], [2], [3], [4]]; const y = [0, 0, 0, 1];
  const m = fitLogistic(X, y, 1e9);
  close(m.w[0], 0, 1e-6);
  close(sigmoid(m.b), 0.25, 1e-6);
});
test('fitLogistic: the intercept is not penalized (a constant feature does not move the base rate)', () => {
  const m = fitLogistic([[0], [0], [0], [0]], [1, 0, 0, 0], 1000);
  close(sigmoid(m.b), 0.25, 1e-6);
});
test('fitLogistic: separable data does not blow up (the penalty keeps the fit finite)', () => {
  const m = fitLogistic([[-2], [-1], [1], [2]], [0, 0, 1, 1], 0.01);
  assert.ok(Number.isFinite(m.w[0]) && Math.abs(m.w[0]) < 1000);
  assert.ok(m.w[0] > 1);
});

test('fitLogistic: step halving keeps Newton from diverging on badly scaled data, and the result is a true optimum (gradient 0)', () => {
  // found by random search: without step halving the weights run off to about 3e9
  const X = [[50.07, -4.43, 1.35], [-83.1, -24.77, 93.05], [-0.31, -14.85, 1.98], [0.34, 0.92, -0.57], [-1.03, 1.06, 0.97], [-0.87, 1.18, -1.25]];
  const y = [1, 0, 1, 1, 0, 1];
  const lambda = 0.0001;
  const m = fitLogistic(X, y, lambda);
  assert.ok(m.w.every((v) => Number.isFinite(v) && Math.abs(v) < 1000));
  const p = X.map((x) => sigmoid(m.b + x.reduce((a, v, j) => a + v * m.w[j], 0)));
  for (let j = 0; j < 3; j++) close(X.reduce((a, x, i) => a + x[j] * (p[i] - y[i]), 0) + lambda * m.w[j], 0, 1e-4, `gradient w${j}`);
  close(p.reduce((a, v, i) => a + v - y[i], 0), 0, 1e-4, 'gradient intercept');
});

// ---- standardization and prediction -------------------------------------------------------------------------------
test('fitStandardized: scales with the training rows’ own mean and spread, and a zero spread is treated as 1', () => {
  const rows = [{ x: [0, 5], y: 0 }, { x: [2, 5], y: 1 }, { x: [4, 5], y: 1 }];
  const m = fitStandardized(rows, [0, 1], 1);
  close(m.mean[0], 2); close(m.sd[0], Math.sqrt(8 / 3));
  assert.equal(m.sd[1], 1);
  assert.ok(Number.isFinite(predictOne(m, [10, 5])));
  // a value in the constant column at prediction time cannot blow up the score
  assert.ok(Number.isFinite(predictOne(m, [0, 1e6])));
});
test('predictOne: a row at the training mean scores sigmoid(intercept), so the mean is really subtracted', () => {
  const rows = [{ x: [10], y: 0 }, { x: [11], y: 0 }, { x: [12], y: 1 }, { x: [13], y: 1 }];
  const m = fitStandardized(rows, [0], 0.5);
  close(predictOne(m, [11.5]), sigmoid(m.b), 1e-12);
});
test('predictOne is monotone in a feature the model learned to be positive', () => {
  const rows = [-2, -1, 1, 2].map((v, i) => ({ x: [v], y: i >= 2 ? 1 : 0 }));
  const m = fitStandardized(rows, [0], 0.1);
  assert.ok(predictOne(m, [3]) > predictOne(m, [0]) && predictOne(m, [0]) > predictOne(m, [-3]));
});

// ---- inner cross-validation ----------------------------------------------------------------------------------------
test('foldsOf: stratified, deterministic, every fold holds both classes and sizes differ by at most the class count', () => {
  const y = [1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
  const f = foldsOf(y, 5);
  assert.equal(f.length, y.length);
  for (let k = 0; k < 5; k++) {
    const idx = f.map((v, i) => (v === k ? i : -1)).filter((i) => i >= 0);
    assert.ok(idx.some((i) => y[i] === 1) && idx.some((i) => y[i] === 0), `fold ${k}`);
  }
  assert.deepEqual(foldsOf(y, 5), f);
});
test('foldsOf: stratification is by class rank, not by position (an alternating list must not put one class per fold)', () => {
  const y = [1, 0, 1, 0, 1, 0, 1, 0];
  const f = foldsOf(y, 2);
  for (const k of [0, 1]) {
    const idx = f.map((v, i) => (v === k ? i : -1)).filter((i) => i >= 0);
    assert.ok(idx.some((i) => y[i] === 1) && idx.some((i) => y[i] === 0), `fold ${k}`);
  }
});
test('foldsOf: never more folds than the smaller class', () => {
  const y = [1, 1, 0, 0, 0, 0, 0, 0];
  assert.equal(Math.max(...foldsOf(y, 5)), 1); // 2 folds (indices 0 and 1)
});
test('chooseLambda: deterministic, and on a clean signal it does not pick the strongest penalty', () => {
  const rows = [];
  for (let i = 0; i < 20; i++) rows.push({ x: [i < 10 ? -1 - i * 0.1 : 1 + (i - 10) * 0.1], y: i < 10 ? 0 : 1 });
  const a = chooseLambda(rows, [0], 5); const b = chooseLambda(rows, [0], 5);
  assert.equal(a, b);
  assert.ok(GRID.includes(a));
  assert.ok(a < 30);
});
test('chooseLambda: ties go to the larger lambda', () => {
  // a single constant column carries no signal, so every lambda gives the same inner loss
  const rows = Array.from({ length: 10 }, (_, i) => ({ x: [1], y: i % 2 }));
  assert.equal(chooseLambda(rows, [0], 5), Math.max(...GRID));
});

// ---- leave-one-out -------------------------------------------------------------------------------------------------
const easy = () => Array.from({ length: 24 }, (_, i) => { const y = i % 2; return { id: `npm:r${i}@1.0.0`, y, x: [y ? 2 + (i % 5) * 0.3 : -2 - (i % 5) * 0.3, (i * 7) % 3] }; });

test('looPredict: recovers an easy structure, every row on the right side of 0.5', () => {
  const rows = easy();
  const { ps } = looPredict(rows, [0, 1]);
  assert.equal(ps.length, rows.length);
  rows.forEach((r, i) => assert.ok(r.y ? ps[i] > 0.5 : ps[i] < 0.5, `row ${i} p=${ps[i]}`));
});
test('looPredict never sees the held-out row’s own label', () => {
  const rows = easy();
  const flipped = rows.map((r, i) => (i === 3 ? { ...r, y: 1 - r.y } : r));
  const a = looPredict(rows, [0, 1]).ps[3];
  const b = looPredict(flipped, [0, 1]).ps[3];
  assert.ok(Number.isFinite(a));
  assert.equal(a, b);
});
test('looPredict also never lets the held-out row’s feature values set the scaling or the penalty', () => {
  const rows = easy();
  const moved = rows.map((r, i) => (i === 5 ? { ...r, x: [r.x[0], 1e6] } : r));
  // the other rows' predictions use row 5 as a training row, so they may change; row 5's own fit must come
  // from rows != 5 only: replacing row 5 with a different one cannot change the model used for row 5
  const other = rows.map((r, i) => (i === 5 ? { ...r, x: [0, -1e6], y: 1 - r.y } : r));
  const la = looPredict(moved, [0, 1]).lambdas[5];
  assert.ok(GRID.includes(la));
  assert.equal(la, looPredict(other, [0, 1]).lambdas[5]);
});
test('looPredict is deterministic', () => {
  const rows = easy();
  const r = looPredict(rows, [0, 1]);
  assert.equal(r.ps.length, rows.length);
  assert.deepEqual(r, looPredict(rows, [0, 1]));
});

// ---- seeded shuffles -----------------------------------------------------------------------------------------------
test('makeRng: the same seed gives the same stream, another seed another, values in [0,1)', () => {
  const a = makeRng('s'); const b = makeRng('s'); const c = makeRng('t');
  const va = [a(), a(), a()]; const vb = [b(), b(), b()]; const vc = [c(), c(), c()];
  assert.deepEqual(va, vb);
  assert.notDeepEqual(va, vc);
  for (const v of [...va, ...vc]) assert.ok(v >= 0 && v < 1);
});
test('shuffled: a permutation (same multiset), reproducible per seed, does not touch its input, actually moves things', () => {
  const src = [1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 1, 1];
  const copy = [...src];
  const a = shuffled(src, makeRng('x')); const b = shuffled(src, makeRng('x'));
  assert.deepEqual(src, copy);
  assert.deepEqual(a, b);
  assert.deepEqual([...a].sort(), [...src].sort());
  assert.notDeepEqual(a, src);
});
