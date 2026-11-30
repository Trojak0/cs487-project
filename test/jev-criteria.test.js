// The four pass/fail criteria from docs/design-jev-training.md, as code. Pure functions over probabilities.
import assert from 'node:assert/strict';
import test from 'node:test';
import { evaluateCriteria, permutationPValue, permutationStats, usefulness } from '../src/jev/criteria.js';
import { looPredict, makeRng, shuffled } from '../src/jev/train.js';

const close = (a, b, msg = '') => assert.ok(Math.abs(a - b) < 1e-9, `${msg} ${a} vs ${b}`);
const row = (id, y, blamed, outcome, extra = {}) => ({ id, y, blamed, outcome, x: [y ? 1 : -1, id.length % 3], ...extra });
// 3 credited malicious, 4 uncredited malicious (u1..u4), 5 clean-pass benign (c1..c5), 2 benign false alarms (f1, f2)
const rows = () => [
  row('npm:m1@1.0.0', 1, true, 'BLOCKED'), row('npm:m2@1.0.0', 1, true, 'REVIEW'), row('npm:m3@1.0.0', 1, true, 'REVIEW'),
  row('npm:u1@1.0.0', 1, false, 'PASS'), row('npm:u2@1.0.0', 1, false, 'PASS'), row('npm:u3@1.0.0', 1, false, 'PASS'), row('npm:u4@1.0.0', 1, false, 'REVIEW'),
  row('npm:c1@1.0.0', 0, false, 'PASS'), row('npm:c2@1.0.0', 0, false, 'PASS'), row('npm:c3@1.0.0', 0, false, 'PASS'), row('npm:c4@1.0.0', 0, false, 'PASS'), row('npm:c5@1.0.0', 0, false, 'PASS'),
  row('npm:f1@1.0.0', 0, true, 'BLOCKED'), row('npm:f2@1.0.0', 0, true, 'REVIEW'),
];
const base = (prior = 0.7, placeholder = 0.5) => ({ models: { prior: { logLoss: prior }, placeholder: { logLoss: placeholder } } });
// probabilities: credited malicious high; uncredited u1,u2 raised to 0.4; u3,u4 left low (0.03); clean benign low; false alarms mid
const goodPs = () => [0.9, 0.9, 0.9, 0.4, 0.4, 0.03, 0.03, 0.02, 0.02, 0.02, 0.02, 0.02, 0.5, 0.5];

test('usefulness: counts the uncredited malicious rows moved out of ALLOW and the clean-pass benign rows pushed out of it', () => {
  const u = usefulness(rows(), goodPs());
  assert.equal(u.uncredited, 4); assert.equal(u.rescued, 2); assert.equal(u.clean, 5); assert.equal(u.pushed, 0);
  close(u.T, 2 / 4 - 0 / 5);
  assert.deepEqual(u.rescuedIds, ['npm:u1@1.0.0', 'npm:u2@1.0.0']);
});
test('usefulness: the boundary p = 0.05 is still ALLOW (not moved out)', () => {
  const ps = goodPs(); ps[3] = 0.05; ps[7] = 0.0500001;
  const u = usefulness(rows(), ps);
  assert.equal(u.rescued, 1); assert.equal(u.pushed, 1);
  assert.deepEqual(u.pushedIds, ['npm:c1@1.0.0']);
});
test('usefulness with other labels (the shuffle) applies the same definitions to the shuffled labels', () => {
  const r = rows();
  const ys = r.map((x) => x.y); ys[0] = 0; ys[7] = 1;       // m1 becomes benign, c1 becomes "malicious"
  const u = usefulness(r, goodPs(), ys);
  assert.equal(u.uncredited, 4 + 1);                         // c1 is unblamed and now "malicious"
  assert.equal(u.clean, 5 - 1);                              // c1 left the clean-pass set; m1 is benign but its outcome is BLOCKED
});
test('usefulness: an empty group counts as a rate of 0, never NaN', () => {
  const r = rows().filter((x) => x.blamed || x.y === 0);     // no uncredited malicious rows at all
  const u = usefulness(r, r.map(() => 0.5));
  assert.ok(Number.isFinite(u.T));
});

test('criterion 1: the model must beat BOTH the prior and the placeholder on leave-one-out log loss', () => {
  const ps = goodPs();
  const ok = evaluateCriteria({ rows: rows(), ps, baselines: base(10, 10), pPerm: 0.01 });
  assert.equal(ok.c1.pass, true);
  assert.equal(evaluateCriteria({ rows: rows(), ps, baselines: base(10, 0.0001), pPerm: 0.01 }).c1.pass, false);
  assert.equal(evaluateCriteria({ rows: rows(), ps, baselines: base(0.0001, 10), pPerm: 0.01 }).c1.pass, false);
});
test('criterion 2: no malicious row may get ALLOW (p <= 0.05), credited or not', () => {
  const res = evaluateCriteria({ rows: rows(), ps: goodPs(), baselines: base(10, 10), pPerm: 0.01 });
  assert.equal(res.c2.pass, false);                                       // u3 and u4 sit at 0.03
  assert.deepEqual(res.c2.allowedMalicious, ['npm:u3@1.0.0', 'npm:u4@1.0.0']);
  const ps = goodPs(); ps[5] = 0.2; ps[6] = 0.2;
  assert.equal(evaluateCriteria({ rows: rows(), ps, baselines: base(10, 10), pPerm: 0.01 }).c2.pass, true);
});
test('criterion 2 and the usefulness counts treat p = 0.05 exactly as ALLOW', () => {
  const ps = goodPs(); ps[5] = 0.05; ps[6] = 0.2; ps[7] = 0.05;
  const res = evaluateCriteria({ rows: rows(), ps, baselines: base(10, 10), pPerm: 0.01 });
  assert.deepEqual(res.c2.allowedMalicious, ['npm:u3@1.0.0']);   // u3 at exactly 0.05 is still an ALLOW
  assert.ok(!res.c3.pushedIds.includes('npm:c1@1.0.0'));          // c1 at exactly 0.05 is not pushed out
});
test('criterion 3: at least 2 uncredited rescued AND at most 2 clean-pass pushed out', () => {
  const c3 = (ps) => evaluateCriteria({ rows: rows(), ps, baselines: base(10, 10), pPerm: 0.01 }).c3;
  assert.equal(c3(goodPs()).pass, true);
  const one = goodPs(); one[4] = 0.03;
  assert.equal(c3(one).pass, false);                                      // only 1 rescued
  const three = goodPs(); [7, 8, 9].forEach((i) => { three[i] = 0.2; });
  assert.equal(c3(three).pass, false);                                    // 3 clean pushed out
  const two = goodPs(); [7, 8].forEach((i) => { two[i] = 0.2; });
  assert.equal(c3(two).pass, true);                                       // exactly 2 is allowed
});
test('criterion 4: the shuffle p-value must be below 0.05', () => {
  const p = (pPerm) => evaluateCriteria({ rows: rows(), ps: goodPs(), baselines: base(10, 10), pPerm }).c4.pass;
  assert.equal(p(0.049), true); assert.equal(p(0.05), false); assert.equal(p(0.4), false);
});
test('allPass is false when only the shuffle check fails', () => {
  const ps = goodPs(); ps[5] = 0.2; ps[6] = 0.2;
  const res = evaluateCriteria({ rows: rows(), ps, baselines: base(10, 10), pPerm: 0.5 });
  assert.equal(res.c1.pass && res.c2.pass && res.c3.pass, true);
  assert.equal(res.allPass, false);
});
test('allPass needs all four; criterion 2 failing alone fails it', () => {
  const ps = goodPs(); ps[5] = 0.2; ps[6] = 0.2;
  assert.equal(evaluateCriteria({ rows: rows(), ps, baselines: base(10, 10), pPerm: 0.01 }).allPass, true);
  assert.equal(evaluateCriteria({ rows: rows(), ps: goodPs(), baselines: base(10, 10), pPerm: 0.01 }).allPass, false);
});

test('permutationPValue: (1 + #{shuffled T >= real T}) / (runs + 1)', () => {
  close(permutationPValue(0.5, [0.1, 0.2, 0.5, 0.9]), (1 + 2) / 5);
  close(permutationPValue(2, [0.1, 0.2]), 1 / 3);
  assert.throws(() => permutationPValue(1, []), /no shuffles|runs/);
});

test('permutationStats: one statistic per shuffle, reproducible per seed, different for another seed', () => {
  const r = Array.from({ length: 16 }, (_, i) => row(`npm:p${i}@1.0.0`, i % 2, i % 4 === 1, 'PASS', { x: [(i % 2) * 2 - 1 + (i % 5) * 0.1, i % 3] }));
  const a = permutationStats(r, [0, 1], { runs: 6, seed: 'A', tAllow: 0.45 });
  const b = permutationStats(r, [0, 1], { runs: 6, seed: 'A', tAllow: 0.45 });
  const c = permutationStats(r, [0, 1], { runs: 6, seed: 'B', tAllow: 0.45 });
  assert.equal(a.length, 6);
  assert.ok(a.every(Number.isFinite));
  assert.deepEqual(a, b);
  assert.notDeepEqual(a, c);
});

test('permutationStats equals a by-hand recomputation: shuffle the labels, train on the shuffled labels, count with the shuffled labels', () => {
  const r = Array.from({ length: 16 }, (_, i) => row(`npm:p${i}@1.0.0`, i % 2, i % 4 === 1, 'PASS', { x: [(i % 2) * 2 - 1 + (i % 5) * 0.1, i % 3] }));
  const got = permutationStats(r, [0, 1], { runs: 3, seed: 'Q', tAllow: 0.45 });
  const rng = makeRng('Q');
  const want = [0, 1, 2].map(() => {
    const ys = shuffled(r.map((x) => x.y), rng);
    return usefulness(r, looPredict(r.map((x, i) => ({ ...x, y: ys[i] })), [0, 1]).ps, ys, 0.45).T;
  });
  assert.deepEqual(got, want);
  const real = usefulness(r, looPredict(r, [0, 1]).ps, r.map((x) => x.y), 0.45).T;
  assert.ok(got.some((t) => t !== real), 'the shuffled statistics are not just the real one repeated');
});
