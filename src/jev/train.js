// Stage 8b (Jev): the one training procedure. Used by `npm run jev:train` to produce weights.json AND by
// `npm run jev:eval` inside every cross-validation fold, so what is evaluated is exactly what is shipped.
//
//   1. Fit logistic regression on all rows (model.js).
//   2. If the small-sample guard allows it, fit Platt scaling on OUT-OF-FOLD scores: split the rows into k
//      stratified folds, train on k-1, score the held-out fold, repeat. Calibrating on the training scores
//      themselves would make the model look calibrated because it has memorized those rows.
import { calibrationGuard, fitPlatt } from './calibrate.js';
import { FEATURE_NAMES, FEATURE_VERSION, vectorFromNamed } from './features.js';
import { DEFAULT_TRAIN, logit, mulberry32, seedFrom, trainLogistic } from './model.js';

export const labelToY = (label) => {
  if (label === 'malicious') return 1;
  if (label === 'benign') return 0;
  throw new Error(`row label must be 'malicious' or 'benign' (got ${JSON.stringify(label)})`);
};

/** Deterministic stratified k-fold assignment: fold index per row, classes spread evenly. */
export function stratifiedFolds(y, k, seed = 'jev-folds-v1') {
  const rand = mulberry32(seedFrom(seed));
  const fold = new Array(y.length);
  for (const cls of [0, 1]) {
    const idx = y.map((v, i) => [v, i]).filter(([v]) => v === cls).map(([, i]) => i);
    for (let i = idx.length - 1; i > 0; i--) { const j = Math.floor(rand() * (i + 1)); [idx[i], idx[j]] = [idx[j], idx[i]]; }
    idx.forEach((rowIdx, n) => { fold[rowIdx] = n % k; });
  }
  return fold;
}

/**
 * @param {{ label: string, features: Record<string, number>, source?: string }[]} rows
 * @param {{ train?: Partial<typeof DEFAULT_TRAIN>, calibrationFolds?: number, calibration?: 'platt'|'none' }} [opts]
 * @returns {Object} a weights object (see weights.json); id/trainedOn/date are filled by the caller
 */
export function trainJev(rows, opts = {}) {
  const train = { ...DEFAULT_TRAIN, ...opts.train };
  const k = opts.calibrationFolds ?? 5;
  const X = rows.map((r) => vectorFromNamed(r.features));
  const y = rows.map((r) => labelToY(r.label));

  const model = trainLogistic(X, y, train);

  let calibration = null;
  let calibrationNote;
  const guard = calibrationGuard(y, 'platt');
  if (opts.calibration === 'none') calibrationNote = 'calibration disabled by option';
  else if (!guard.ok) calibrationNote = `not calibrated: ${guard.reason}`;
  else {
    const folds = stratifiedFolds(y, k);
    const oof = new Array(rows.length);
    for (let f = 0; f < k; f++) {
      const tr = rows.map((_, i) => i).filter((i) => folds[i] !== f);
      const m = trainLogistic(tr.map((i) => X[i]), tr.map((i) => y[i]), train);
      rows.forEach((_, i) => { if (folds[i] === f) oof[i] = logit(m, X[i]); });
    }
    const fit = fitPlatt(oof, y);
    if (fit.rejected) calibrationNote = `Platt fit rejected (${fit.rejected}); raw scores used`;
    else { calibration = { method: 'platt', a: fit.a, b: fit.b }; calibrationNote = `Platt scaling on ${k}-fold out-of-fold scores`; }
  }

  const bySource = {};
  for (const r of rows) {
    const s = r.source ?? 'unknown';
    bySource[s] ??= { malicious: 0, benign: 0 };
    bySource[s][r.label]++;
  }

  return {
    featureVersion: FEATURE_VERSION,
    featureNames: [...FEATURE_NAMES],
    weights: Object.fromEntries(FEATURE_NAMES.map((n, i) => [n, model.weights[i]])),
    bias: model.bias,
    calibration,
    calibrationNote,
    samples: rows.length,
    classCounts: { malicious: y.filter((v) => v).length, benign: y.filter((v) => !v).length },
    bySource,
    training: { ...train, epochsRun: model.epochs, finalLoss: model.loss },
  };
}
