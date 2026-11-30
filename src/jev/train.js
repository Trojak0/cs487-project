// Training the learned judge: L2-regularized logistic regression in plain JavaScript, with standardization,
// an inner cross-validation for the penalty, and leave-one-out prediction. No dependency, no randomness
// (the only seeded randomness is the label shuffle of the permutation check). Plan: docs/design-jev-training.md.
//
// The rule that makes leave-one-out honest: everything about row i's prediction (which columns, the scaling, the
// penalty, the weights) is computed from the OTHER rows. The tests flip the held-out row's label and move its
// features and check its own prediction does not change.

export const GRID = Object.freeze([0.01, 0.03, 0.1, 0.3, 1, 3, 10, 30]);
export const PRIMARY = /^(install|exercise|rules|claims|cmp)_/;
export const DIAGNOSTIC = /^(install|exercise|rules|claims|cmp|meta)_/;

/** Indices of the features matching `pattern` that are not constant across `rows` (no labels are looked at). */
export function selectColumns(names, rows, pattern) {
  const cols = [];
  names.forEach((n, i) => {
    if (!pattern.test(n)) return;
    if (rows.some((r) => r.x[i] !== rows[0].x[i])) cols.push(i);
  });
  return cols;
}

/** Solve A x = b by Gaussian elimination with partial pivoting. A is not modified. */
export function solve(A, b) {
  const n = b.length;
  const M = A.map((row, i) => [...row, b[i]]);
  for (let c = 0; c < n; c++) {
    let p = c;
    for (let r = c + 1; r < n; r++) if (Math.abs(M[r][c]) > Math.abs(M[p][c])) p = r;
    if (Math.abs(M[p][c]) < 1e-12) throw new Error('solve: the system is singular');
    [M[c], M[p]] = [M[p], M[c]];
    for (let r = c + 1; r < n; r++) {
      const f = M[r][c] / M[c][c];
      for (let k = c; k <= n; k++) M[r][k] -= f * M[c][k];
    }
  }
  const x = new Array(n).fill(0);
  for (let r = n - 1; r >= 0; r--) {
    let s = M[r][n];
    for (let k = r + 1; k < n; k++) s -= M[r][k] * x[k];
    x[r] = s / M[r][r];
  }
  return x;
}

const sigmoid = (z) => (z >= 0 ? 1 / (1 + Math.exp(-z)) : Math.exp(z) / (1 + Math.exp(z)));

/**
 * Minimize  sum_i logloss_i + lambda/2 * ||w||^2  (the intercept b is not penalized) by Newton's method with step halving.
 * @param {number[][]} X rows of already-standardized features
 * @param {number[]} y 0/1 labels
 */
export function fitLogistic(X, y, lambda) {
  const n = X.length; const d = X[0].length;
  const theta = new Array(d + 1).fill(0);               // [w..., b]
  const z = (t, x) => { let s = t[d]; for (let j = 0; j < d; j++) s += t[j] * x[j]; return s; };
  const objective = (t) => {
    let o = 0;
    for (let i = 0; i < n; i++) { const s = z(t, X[i]); o += Math.log1p(Math.exp(-Math.abs(s))) + Math.max(s, 0) - y[i] * s; }
    for (let j = 0; j < d; j++) o += 0.5 * lambda * t[j] * t[j];
    return o;
  };
  let cur = objective(theta);
  for (let it = 0; it < 100; it++) {
    const g = new Array(d + 1).fill(0);
    const H = Array.from({ length: d + 1 }, () => new Array(d + 1).fill(0));
    for (let i = 0; i < n; i++) {
      const p = sigmoid(z(theta, X[i])); const v = p * (1 - p); const r = p - y[i];
      const xi = [...X[i], 1];
      for (let a = 0; a <= d; a++) {
        g[a] += r * xi[a];
        for (let c = 0; c <= d; c++) H[a][c] += v * xi[a] * xi[c];
      }
    }
    for (let j = 0; j < d; j++) { g[j] += lambda * theta[j]; H[j][j] += lambda; }
    H[d][d] += 1e-9;                                      // the unpenalized intercept can sit on a flat ridge
    const step = solve(H, g);
    let t = 1; let next;
    for (; t > 1e-6; t /= 2) {
      next = theta.map((v, j) => v - t * step[j]);
      if (objective(next) <= cur + 1e-12) break;
    }
    const move = Math.max(...step.map((s) => Math.abs(s * t)));
    const nextObj = objective(next);
    theta.splice(0, d + 1, ...next); cur = nextObj;
    if (move < 1e-9) break;
  }
  return { w: theta.slice(0, d), b: theta[d] };
}

/** Standardize with the training rows' own mean and spread (a spread of 0 counts as 1), then fit. */
export function fitStandardized(rows, cols, lambda) {
  const n = rows.length;
  const mean = cols.map((c) => rows.reduce((a, r) => a + r.x[c], 0) / n);
  const sd = cols.map((c, k) => { const v = Math.sqrt(rows.reduce((a, r) => a + (r.x[c] - mean[k]) ** 2, 0) / n); return v > 0 ? v : 1; });
  const X = rows.map((r) => cols.map((c, k) => (r.x[c] - mean[k]) / sd[k]));
  const { w, b } = fitLogistic(X, rows.map((r) => r.y), lambda);
  return { cols: [...cols], mean, sd, w, b, lambda };
}

export function predictOne(model, x) {
  let s = model.b;
  model.cols.forEach((c, k) => { s += model.w[k] * ((x[c] - model.mean[k]) / model.sd[k]); });
  return sigmoid(s);
}

/** Stratified fold assignment with no randomness: within each class, rank i goes to fold i % k. k is capped at the smaller class. */
export function foldsOf(y, k) {
  const kk = Math.max(2, Math.min(k, y.filter((v) => v === 1).length, y.filter((v) => v === 0).length));
  const fold = new Array(y.length).fill(0);
  for (const cls of [0, 1]) {
    let rank = 0;
    y.forEach((v, i) => { if (v === cls) fold[i] = rank++ % kk; });
  }
  return fold;
}

const logLossOf = (ps, ys) => ps.reduce((a, p, i) => { const q = Math.min(1 - 1e-6, Math.max(1e-6, p)); return a - (ys[i] ? Math.log(q) : Math.log(1 - q)); }, 0) / ps.length;

/** Pick lambda from GRID by inner cross-validation on `rows` (the training fold). A tie goes to the larger lambda. */
export function chooseLambda(rows, cols, k = 5) {
  const y = rows.map((r) => r.y);
  const fold = foldsOf(y, k);
  const kk = Math.max(...fold) + 1;
  let best = null;
  for (const lambda of GRID) {
    const ps = new Array(rows.length);
    for (let f = 0; f < kk; f++) {
      const train = rows.filter((_, i) => fold[i] !== f);
      const m = fitStandardized(train, cols, lambda);
      rows.forEach((r, i) => { if (fold[i] === f) ps[i] = predictOne(m, r.x); });
    }
    const loss = logLossOf(ps, y);
    if (best === null || loss < best.loss - 1e-12 || Math.abs(loss - best.loss) <= 1e-12) best = { loss, lambda };
  }
  return best.lambda;
}

/** Leave-one-out predictions. Row i is predicted by a model built from the other rows only. */
export function looPredict(rows, cols, { k = 5 } = {}) {
  const ps = []; const lambdas = [];
  rows.forEach((row, i) => {
    const train = rows.filter((_, j) => j !== i);
    const lambda = chooseLambda(train, cols, k);
    ps.push(predictOne(fitStandardized(train, cols, lambda), row.x));
    lambdas.push(lambda);
  });
  return { ps, lambdas };
}

/** A small seeded generator (mulberry32 over a string hash): reproducible, uniform enough for shuffling. */
export function makeRng(seed) {
  let h = 1779033703 ^ String(seed).length;
  for (let i = 0; i < String(seed).length; i++) { h = Math.imul(h ^ String(seed).charCodeAt(i), 3432918353); h = (h << 13) | (h >>> 19); }
  let a = h >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/** Fisher-Yates on a copy. */
export function shuffled(list, rng) {
  const a = [...list];
  for (let i = a.length - 1; i > 0; i--) { const j = Math.floor(rng() * (i + 1)); [a[i], a[j]] = [a[j], a[i]]; }
  return a;
}
