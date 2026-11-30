// Stage 8b (Jev, the "System One" judge): a fast learned model over features from every stage, with a
// calibrated probability, a decision with a manual-review band, and the explainable rules as a floor.
//
//   inputs ──► extractFeatures ──► logistic score ──► calibration ──► thresholds ──► hard overrides ──► JevResult
//                                   (weights.json)     (Platt)        (thresholds.js)  (never un-block the rules)
//
// Jev does not replace the rules judge. It reads the rules Verdict (passed in) as some of its features, carries it in
// the result for comparison, and can never ALLOW what the rules flag HIGH (see thresholds.js for why).
// The Verdict contract is unchanged: JevResult wraps one (src/jev/types.js).
import { readFileSync } from 'node:fs';
import { applyCalibration } from './calibrate.js';
import { extractFeatures, FEATURE_DOCS, FEATURE_NAMES, FEATURE_VERSION } from './features.js';
import { dot } from './model.js';
import { decide, DEFAULT_THRESHOLDS, hardOverrides } from './thresholds.js';

export const DEFAULT_WEIGHTS_PATH = new URL('./weights.json', import.meta.url);

/**
 * Load and validate a weights object (or a path to weights.json). Refuses weights trained on a different
 * feature list: a weight multiplying the wrong feature is a silent, total failure.
 */
export function loadWeights(src = DEFAULT_WEIGHTS_PATH) {
  const w = typeof src === 'string' || src instanceof URL ? JSON.parse(readFileSync(src, 'utf8')) : src;
  if (!w || typeof w !== 'object') throw new Error('weights: not an object');
  for (const k of ['id', 'trainedOn', 'samples', 'featureVersion', 'featureNames', 'weights', 'bias']) {
    if (!(k in w)) throw new Error(`weights: missing field '${k}'`);
  }
  if (w.featureVersion !== FEATURE_VERSION) throw new Error(`weights: featureVersion ${w.featureVersion} does not match code ${FEATURE_VERSION}; retrain`);
  if (w.featureNames.length !== FEATURE_NAMES.length || w.featureNames.some((n, i) => n !== FEATURE_NAMES[i])) {
    throw new Error('weights: featureNames differ from FEATURE_NAMES (order matters); retrain');
  }
  for (const n of FEATURE_NAMES) {
    if (!Number.isFinite(w.weights[n])) throw new Error(`weights: weight for ${n} is not a finite number`);
  }
  if (!Number.isFinite(w.bias)) throw new Error('weights: bias is not a finite number');
  return w;
}

/**
 * Check the inputs. Unlike a standalone scorer, Jev never computes the rules verdict itself: our judge()
 * needs the install outcome, and the pipeline already holds the DECISIVE verdict (install plus load runs).
 * Passing it in keeps one source of truth for "what do the rules say", and it is the baseline Jev's
 * training rows must use too. A missing or UNKNOWN verdict means nothing was observed: TASTER is a
 * dynamic-analysis tool, so a metadata-only guess dressed as a behavior verdict is refused, loudly.
 * @returns {{ inputs: Object, notes: string[] }}
 */
export function resolveInputs(inputs = {}) {
  const { rulesVerdict } = inputs;
  if (!rulesVerdict) throw new Error('jevJudge: need a rulesVerdict (the rules baseline; Jev does not compute it)');
  if (rulesVerdict.verdict === 'UNKNOWN') throw new Error('jevJudge: the rules verdict is UNKNOWN, so there is no behavior evidence to judge');
  if (!['SAFE', 'SUSPICIOUS', 'MALICIOUS'].includes(rulesVerdict.verdict)) throw new Error(`jevJudge: rulesVerdict.verdict must be SAFE, SUSPICIOUS or MALICIOUS (got ${String(rulesVerdict.verdict)})`);
  return { inputs, notes: [] };
}

const MISSING_NOTE = {
  installEvidence: 'no install-run Evidence: install_* features are 0 and missing_install is 1',
  exerciseEvidence: 'no exercise run: exercise_* features are 0 and missing_exercise is 1, so behavior that only happens on require() is invisible',
  metadata: 'no metadata report: meta_* features are 0 and missing_metadata is 1',
  claims: 'no claims: claims_* features are 0 and missing_claims is 1',
  comparison: 'no claims-vs-observed comparison: cmp_* features are 0 and missing_compare is 1',
};

/**
 * @param {Object} inputs   { rulesVerdict (required), installEvidence?, exerciseEvidence?, metadata?, claims?, comparison? }
 * @param {{ weights?: Object|string|URL, thresholds?: { tAllow: number, tBlock: number }, topK?: number }} [opts]
 * @returns {import('./types.js').JevResult}
 */
export function jevJudge(inputs, opts = {}) {
  const w = loadWeights(opts.weights ?? DEFAULT_WEIGHTS_PATH);
  const thresholds = opts.thresholds ?? w.thresholds ?? DEFAULT_THRESHOLDS;
  const topK = opts.topK ?? 6;
  const { inputs: full, notes } = resolveInputs(inputs);

  const fx = extractFeatures(full);
  const wv = FEATURE_NAMES.map((n) => w.weights[n]);
  const score = dot(wv, fx.values) + w.bias;
  const pMalicious = applyCalibration(w.calibration ?? null, score);

  const overrides = hardOverrides(full);
  const calibratedOnRealData = w.calibratedOnRealData === true;
  const { decision, notes: decisionNotes } = decide(pMalicious, { overrides, rulesVerdict: full.rulesVerdict.verdict, calibratedOnRealData, thresholds });

  // Contributions are in log-odds (before calibration): positive pushes toward MALICIOUS. Zero-valued
  // features contribute nothing and are left out, so the list is "what about THIS package moved the score".
  const explanation = FEATURE_NAMES
    .map((name, i) => ({ name, value: round(fx.values[i]), weight: round(wv[i]), contribution: round(fx.values[i] * wv[i]) }))
    .filter((e) => e.contribution !== 0)
    .sort((a, b) => Math.abs(b.contribution) - Math.abs(a.contribution) || a.name.localeCompare(b.name))
    .slice(0, topK);

  for (const m of fx.missing) if (MISSING_NOTE[m]) notes.push(MISSING_NOTE[m]);
  if (!calibratedOnRealData) notes.push('advisory: the pipeline outcome ignores this result until the weights are trained on real labeled runs');
  if (!calibratedOnRealData) notes.push(`weights '${w.id}' are a placeholder (trained on: ${w.trainedOn}); not evidence of real-world accuracy`);
  if (!w.calibration) notes.push(`probability is the raw model output, not calibrated (${w.calibrationNote ?? 'no calibration map'})`);
  notes.push(...decisionNotes);

  return {
    label: pMalicious >= 0.5 ? 'MALICIOUS' : 'SAFE',
    pMalicious,
    confidence: Math.max(pMalicious, 1 - pMalicious),
    decision,
    advisory: !calibratedOnRealData,
    explanation,
    rules: full.rulesVerdict,
    model: { id: w.id, trainedOn: w.trainedOn, samples: w.samples },
    notes,
  };
}

const round = (x) => Math.round(x * 1e4) / 1e4;

/** A short human-readable rendering. Feature names are ours (never package text), so nothing to escape. */
export function renderJev(r) {
  const sign = (x) => (x >= 0 ? `+${x.toFixed(2)}` : x.toFixed(2));
  const out = [
    `JEV: ${r.decision}${r.advisory ? ' (advisory)' : ''}   (label ${r.label}, p(malicious) = ${r.pMalicious.toFixed(3)}, confidence ${r.confidence.toFixed(3)})`,
    `  rules baseline: ${r.rules.verdict}${r.rules.findings.length ? ` (${[...new Set(r.rules.findings.map((f) => f.rule))].join(', ')})` : ''}`,
    `  model: ${r.model.id}, ${r.model.samples} samples (${r.model.trainedOn})`,
  ];
  if (r.explanation.length) {
    out.push('  top reasons (log-odds; + toward malicious, - toward benign):');
    for (const e of r.explanation) out.push(`    ${sign(e.contribution).padStart(6)}  ${e.name} = ${e.value}   ${FEATURE_DOCS[e.name] ?? ''}`);
  } else {
    out.push('  top reasons: none (every feature was 0; the score is the bias alone)');
  }
  for (const n of r.notes) out.push(`  note: ${n}`);
  return out.join('\n');
}
