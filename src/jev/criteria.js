// The four pass/fail criteria of docs/design-jev-training.md, as code. Written before any real training run.
import { scoreMetrics } from './baselines.js';
import { DEFAULT_THRESHOLDS } from './thresholds.js';
import { looPredict, makeRng, shuffled } from './train.js';

const rate = (k, n) => (n > 0 ? k / n : 0);

/**
 * Criterion 3's two counts and the statistic used by criterion 4.
 * "Uncredited" = labeled malicious and the rules did not blame the package itself. "Clean pass" = labeled benign and the
 * pipeline outcome was PASS. Moved out of ALLOW = probability above tAllow. `ys` lets the shuffle apply the same
 * definitions to shuffled labels.
 */
export function usefulness(rows, ps, ys = rows.map((r) => r.y), tAllow = DEFAULT_THRESHOLDS.tAllow) {
  const u = []; const c = [];
  rows.forEach((r, i) => {
    if (ys[i] === 1 && !r.blamed) u.push(i);
    if (ys[i] === 0 && r.outcome === 'PASS') c.push(i);
  });
  const rescuedIdx = u.filter((i) => ps[i] > tAllow);
  const pushedIdx = c.filter((i) => ps[i] > tAllow);
  return {
    uncredited: u.length, rescued: rescuedIdx.length, clean: c.length, pushed: pushedIdx.length,
    rescuedIds: rescuedIdx.map((i) => rows[i].id), pushedIds: pushedIdx.map((i) => rows[i].id),
    T: rate(rescuedIdx.length, u.length) - rate(pushedIdx.length, c.length),
  };
}

/** One-sided p-value of the real statistic against the shuffled ones. */
export function permutationPValue(tReal, tShuffled) {
  if (!tShuffled.length) throw new Error('permutationPValue: no shuffles (runs must be at least 1)');
  return (1 + tShuffled.filter((t) => t >= tReal).length) / (tShuffled.length + 1);
}

/** The statistic of each of `runs` full leave-one-out runs on shuffled labels. Slow by design: it repeats the whole procedure. */
export function permutationStats(rows, cols, { runs = 200, seed = 'taster-jev-2026-11', k = 5, tAllow = DEFAULT_THRESHOLDS.tAllow } = {}) {
  const rng = makeRng(seed);
  const out = [];
  for (let r = 0; r < runs; r++) {
    const ys = shuffled(rows.map((x) => x.y), rng);
    const permuted = rows.map((x, i) => ({ ...x, y: ys[i] }));
    out.push(usefulness(rows, looPredict(permuted, cols, { k }).ps, ys, tAllow).T);
  }
  return out;
}

/**
 * @param {{ rows: object[], ps: number[], baselines: { models: { prior: {logLoss:number}, placeholder: {logLoss:number} } }, pPerm: number }} a
 */
export function evaluateCriteria({ rows, ps, baselines, pPerm, thresholds = DEFAULT_THRESHOLDS }) {
  const ys = rows.map((r) => r.y);
  const m = scoreMetrics(ps, ys);
  const c1 = { logLoss: m.logLoss, brier: m.brier, prior: baselines.models.prior.logLoss, placeholder: baselines.models.placeholder.logLoss };
  c1.pass = m.logLoss < c1.prior && m.logLoss < c1.placeholder;
  const allowedMalicious = rows.filter((r, i) => r.y === 1 && ps[i] <= thresholds.tAllow).map((r) => r.id);
  const c2 = { pass: allowedMalicious.length === 0, allowedMalicious };
  const u = usefulness(rows, ps, ys, thresholds.tAllow);
  const c3 = { ...u, pass: u.rescued >= 2 && u.pushed <= 2 };
  const c4 = { p: pPerm, pass: pPerm < 0.05 };
  return { c1, c2, c3, c4, allPass: c1.pass && c2.pass && c3.pass && c4.pass };
}
