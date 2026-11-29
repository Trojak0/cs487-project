// Stage 8b (Jev): logistic regression in plain JavaScript.
//
// Why logistic regression and not something bigger:
//  - It is readable. The score is bias + sum(weight_i * feature_i), so "why did Jev say this" is answered by
//    listing the largest weight*value terms. That keeps CLAUDE.md principle 6 (every verdict explainable).
//  - It trains on tiny data. We have a handful of real runs and some synthetic rows; a model with one
//    number per feature is about as much as that can support.
//  - It is fast: one dot product, microseconds. The "System One" judge must be cheap enough to run on
//    every package of a dependency tree.
//  - No dependencies, so nothing new enters the supply chain of a supply-chain scanner.
//
// Training is full-batch gradient descent on the mean log-loss plus an L2 penalty on the weights (not on
// the bias). L2 matters more than usual here: synthetic profiles are close to separable, and without a
// penalty the weights grow without bound and every probability becomes 0 or 1. The penalty keeps the raw
// scores finite so calibration has something to work with.
//
// Determinism: the only randomness is the initial weights, drawn from a seeded PRNG (mulberry32). Same
// rows + same options + same seed = bit-identical weights. Full-batch GD has no sampling order to vary.

/** Small, seeded, well-known PRNG. Returns floats in [0, 1). */
export function mulberry32(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/** Turn a string seed into a 32-bit integer (FNV-1a), so seeds can be readable names. */
export function seedFrom(s) {
  if (typeof s === 'number') return s >>> 0;
  let h = 0x811c9dc5;
  for (const ch of String(s)) { h ^= ch.charCodeAt(0); h = Math.imul(h, 0x01000193) >>> 0; }
  return h >>> 0;
}

// Clamp before exp() so a huge score cannot overflow to Infinity/NaN.
export const sigmoid = (z) => 1 / (1 + Math.exp(-Math.max(-35, Math.min(35, z))));

export const DEFAULT_TRAIN = Object.freeze({ l2: 0.05, learningRate: 0.5, epochs: 4000, seed: 'jev-lr-v1', tolerance: 1e-9 });

/**
 * @param {number[][]} X   rows of feature vectors, all the same length
 * @param {number[]} y     0 (benign) or 1 (malicious), one per row
 * @param {Partial<typeof DEFAULT_TRAIN>} [opts]
 * @returns {{ weights: number[], bias: number, epochs: number, loss: number }}
 */
export function trainLogistic(X, y, opts = {}) {
  const o = { ...DEFAULT_TRAIN, ...opts };
  if (!X.length || X.length !== y.length) throw new Error('trainLogistic: need as many labels as rows, and at least one row');
  const d = X[0].length;
  if (X.some((r) => r.length !== d)) throw new Error('trainLogistic: rows have different lengths');
  if (y.some((v) => v !== 0 && v !== 1)) throw new Error('trainLogistic: labels must be 0 or 1');

  const rand = mulberry32(seedFrom(o.seed));
  const w = Array.from({ length: d }, () => (rand() - 0.5) * 0.02);
  let b = 0;
  const n = X.length;
  let prev = Infinity;
  let loss = Infinity;
  let epoch = 0;
  for (; epoch < o.epochs; epoch++) {
    const gw = new Array(d).fill(0);
    let gb = 0;
    loss = 0;
    for (let i = 0; i < n; i++) {
      const p = sigmoid(dot(w, X[i]) + b);
      const err = p - y[i];
      for (let j = 0; j < d; j++) gw[j] += err * X[i][j];
      gb += err;
      loss -= y[i] ? Math.log(Math.max(p, 1e-15)) : Math.log(Math.max(1 - p, 1e-15));
    }
    loss = loss / n + (o.l2 / 2) * dot(w, w);
    for (let j = 0; j < d; j++) w[j] -= o.learningRate * (gw[j] / n + o.l2 * w[j]);
    b -= o.learningRate * (gb / n);
    if (Math.abs(prev - loss) < o.tolerance) { epoch++; break; }
    prev = loss;
  }
  return { weights: w, bias: b, epochs: epoch, loss };
}

export function dot(a, b) {
  let s = 0;
  for (let i = 0; i < a.length; i++) s += a[i] * b[i];
  return s;
}

/** Raw score (log-odds) before calibration. */
export const logit = (model, x) => dot(model.weights, x) + model.bias;

/** Uncalibrated probability. */
export const predictRaw = (model, x) => sigmoid(logit(model, x));
