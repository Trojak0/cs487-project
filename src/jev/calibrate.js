// Stage 8b (Jev): calibration and calibration metrics.
//
// A raw logistic score is a ranking that happens to lie between 0 and 1. "Calibrated" means: of all the
// packages Jev calls 0.8, about 80% really are malicious. The decision thresholds (thresholds.js) only mean
// what they say if that holds, so Jev's probability goes through a calibration map fitted on scores the model
// did NOT train on (out-of-fold scores; see trainJev in train.js).
//
// Two maps:
//  - Platt scaling: p = sigmoid(a * logit + b). Two parameters, so it is usable on small data. Fitted with
//    Platt's target smoothing (targets (N+ + 1)/(N+ + 2) and 1/(N- + 2) instead of 1 and 0), which keeps
//    a and b finite when the scores separate the classes perfectly, as they do on synthetic profiles.
//  - Isotonic regression (pool adjacent violators): a free-form monotone step function. More flexible,
//    needs much more data; with too few samples it memorizes the training scores.
//
// Small-sample guard: with fewer than MIN_PLATT rows, or fewer than MIN_PER_CLASS of either class, we do
// NOT calibrate and say so. Fitting two parameters to six numbers would look like calibration without being
// it. Isotonic needs MIN_ISOTONIC rows.
import { sigmoid } from './model.js';

export const MIN_PLATT = 30;
export const MIN_PER_CLASS = 5;
export const MIN_ISOTONIC = 200;

const counts = (y) => ({ pos: y.filter((v) => v === 1).length, neg: y.filter((v) => v === 0).length });

/**
 * Decide whether a calibration map may be fitted on this many samples.
 * @returns {{ ok: boolean, reason: string|null }}
 */
export function calibrationGuard(y, method = 'platt') {
  const { pos, neg } = counts(y);
  const min = method === 'isotonic' ? MIN_ISOTONIC : MIN_PLATT;
  if (y.length < min) return { ok: false, reason: `${y.length} samples < ${min} needed for ${method} calibration` };
  if (pos < MIN_PER_CLASS || neg < MIN_PER_CLASS) return { ok: false, reason: `need >= ${MIN_PER_CLASS} of each class (have ${pos} malicious, ${neg} benign)` };
  return { ok: true, reason: null };
}

/**
 * Fit Platt scaling p = sigmoid(a*s + b) to raw scores s (logits) and labels y by Newton's method.
 * @returns {{ method: 'platt', a: number, b: number }}
 */
export function fitPlatt(scores, y, { iterations = 100 } = {}) {
  const { pos, neg } = counts(y);
  const hi = (pos + 1) / (pos + 2);
  const lo = 1 / (neg + 2);
  const t = y.map((v) => (v ? hi : lo));
  let a = 1;
  let b = 0;
  for (let it = 0; it < iterations; it++) {
    // gradient and Hessian of the cross-entropy in (a, b)
    let ga = 0, gb = 0, haa = 1e-9, hab = 0, hbb = 1e-9;
    for (let i = 0; i < scores.length; i++) {
      const p = sigmoid(a * scores[i] + b);
      const e = p - t[i];
      const w = p * (1 - p);
      ga += e * scores[i]; gb += e;
      haa += w * scores[i] * scores[i]; hab += w * scores[i]; hbb += w;
    }
    const det = haa * hbb - hab * hab;
    if (Math.abs(det) < 1e-15) break;
    const da = (hbb * ga - hab * gb) / det;
    const db = (haa * gb - hab * ga) / det;
    a -= da; b -= db;
    if (Math.abs(da) < 1e-10 && Math.abs(db) < 1e-10) break;
  }
  // A negative slope would mean "higher raw score = less malicious", i.e. the model is worse than useless on
  // the held-out scores. Calibration must not quietly flip the model; refuse and keep the raw scores.
  if (!(a > 0)) return { method: 'platt', a: 1, b: 0, rejected: `fitted slope ${a.toFixed(3)} is not positive` };
  return { method: 'platt', a, b };
}

/**
 * Fit isotonic regression (pool adjacent violators) to probabilities p and labels y.
 * @returns {{ method: 'isotonic', x: number[], y: number[] }}  step function: thresholds and values, both non-decreasing
 */
export function fitIsotonic(p, y) {
  const idx = p.map((_, i) => i).sort((i, j) => p[i] - p[j]);
  /** @type {{ sum: number, n: number, lo: number }[]} */
  const blocks = [];
  for (const i of idx) {
    blocks.push({ sum: y[i], n: 1, lo: p[i] });
    while (blocks.length > 1 && blocks.at(-2).sum / blocks.at(-2).n > blocks.at(-1).sum / blocks.at(-1).n) {
      const last = blocks.pop();
      const prev = blocks.at(-1);
      prev.sum += last.sum; prev.n += last.n;
    }
  }
  return { method: 'isotonic', x: blocks.map((bl) => bl.lo), y: blocks.map((bl) => bl.sum / bl.n) };
}

/**
 * Apply a calibration map. `null` (no map, e.g. the small-sample guard refused) returns the raw sigmoid.
 * @param {null | { method: 'platt', a: number, b: number } | { method: 'isotonic', x: number[], y: number[] }} cal
 * @param {number} score   the model's raw logit
 */
export function applyCalibration(cal, score) {
  if (!cal) return sigmoid(score);
  if (cal.method === 'platt') return sigmoid(cal.a * score + cal.b);
  if (cal.method === 'isotonic') {
    const p = sigmoid(score);
    let k = 0;
    while (k + 1 < cal.x.length && cal.x[k + 1] <= p) k++;
    return cal.y[k];
  }
  throw new Error(`unknown calibration method ${cal.method}`);
}

// ---- metrics ----------------------------------------------------------------------------------

/** Brier score: mean squared error of the probability. 0 is perfect; always guessing 0.5 scores 0.25. */
export function brier(p, y) {
  if (!p.length) return NaN;
  return p.reduce((s, pi, i) => s + (pi - y[i]) ** 2, 0) / p.length;
}

/**
 * Reliability bins: split [0, 1] into equal-width bins and compare the mean predicted probability with the
 * observed fraction of malicious samples in each.
 * @returns {{ lo: number, hi: number, n: number, meanP: number|null, fracPositive: number|null }[]}
 */
export function reliabilityBins(p, y, bins = 10) {
  const out = Array.from({ length: bins }, (_, k) => ({ lo: k / bins, hi: (k + 1) / bins, n: 0, sumP: 0, pos: 0 }));
  p.forEach((pi, i) => {
    const k = Math.min(bins - 1, Math.floor(pi * bins));
    out[k].n++; out[k].sumP += pi; out[k].pos += y[i];
  });
  return out.map(({ lo, hi, n, sumP, pos }) => ({ lo, hi, n, meanP: n ? sumP / n : null, fracPositive: n ? pos / n : null }));
}

/** Expected calibration error: bin-size-weighted mean gap between predicted and observed. */
export function ece(p, y, bins = 10) {
  if (!p.length) return NaN;
  return reliabilityBins(p, y, bins).reduce((s, b) => (b.n ? s + (b.n / p.length) * Math.abs(b.meanP - b.fracPositive) : s), 0);
}
