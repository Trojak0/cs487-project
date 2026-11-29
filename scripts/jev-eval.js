// Evaluate Jev against the rules baseline on the same rows.
//   npm run jev:eval                         datasets/jev/train.jsonl
//   npm run jev:eval -- --data=<file.jsonl> [--folds=10]
//
// Two protocols, both using trainJev() (the exact procedure that produces weights.json, calibration included)
// inside every split, so nothing is scored by a model that saw it:
//   1. Stratified k-fold cross-validation. Optimistic on synthetic data: every profile appears in training.
//   2. Leave-one-profile-out (LOPO). Hold out ALL rows of one profile (e.g. every reverse shell), train on the
//      rest, score the held-out profile. This asks the question that matters: does Jev handle a kind of
//      package it has never seen? It is the honest number of the two.
//
// Four decision policies are compared on each row:
//   rules        the rules verdict alone: SAFE->ALLOW, SUSPICIOUS->MANUAL_REVIEW, MALICIOUS->BLOCK
//   jev-raw      Jev's thresholds only, no floor (to show what the floor is protecting against)
//   jev+floor    thresholds + hard overrides: the policy once weights are trained on real data
//   jev-shipped  thresholds + floor + the placeholder guard (agree with the rules or review): what runs today
import { applyCalibration, brier, ece, reliabilityBins } from '../src/jev/calibrate.js';
import { readJsonl } from '../src/jev/dataset.js';
import { FEATURE_NAMES, vectorFromNamed } from '../src/jev/features.js';
import { dot } from '../src/jev/model.js';
import { decide, DEFAULT_THRESHOLDS, RULES_DECISION, thresholdDecision } from '../src/jev/thresholds.js';
import { labelToY, stratifiedFolds, trainJev } from '../src/jev/train.js';

const arg = (name, fallback) => process.argv.find((a) => a.startsWith(`--${name}=`))?.slice(name.length + 3) ?? fallback;
const dataPath = arg('data', new URL('../datasets/jev/train.jsonl', import.meta.url).pathname);
const k = Number(arg('folds', 10));
const rows = readJsonl(dataPath);
const y = rows.map((r) => labelToY(r.label));
const X = rows.map((r) => vectorFromNamed(r.features));

const predict = (w, x) => applyCalibration(w.calibration, dot(FEATURE_NAMES.map((n) => w.weights[n]), x) + w.bias);

function crossValidate() {
  const folds = stratifiedFolds(y, k, 'jev-eval-folds-v1');
  const p = new Array(rows.length);
  const cal = [];
  for (let f = 0; f < k; f++) {
    const tr = rows.filter((_, i) => folds[i] !== f);
    const w = trainJev(tr);
    cal.push(w.calibration ? 'platt' : 'none');
    rows.forEach((_, i) => { if (folds[i] === f) p[i] = predict(w, X[i]); });
  }
  return { p, note: `${k}-fold stratified CV; calibration per fold: ${summarize(cal)}` };
}

// Fixture rows are each their own group; synthetic rows group by profile.
const groupOf = (r) => r.profile ?? r.id;
function leaveOneProfileOut() {
  const groups = [...new Set(rows.map(groupOf))];
  const p = new Array(rows.length);
  const cal = [];
  for (const g of groups) {
    const tr = rows.filter((r) => groupOf(r) !== g);
    const w = trainJev(tr);
    cal.push(w.calibration ? 'platt' : 'none');
    rows.forEach((r, i) => { if (groupOf(r) === g) p[i] = predict(w, X[i]); });
  }
  return { p, note: `leave-one-profile-out over ${groups.length} groups; calibration per split: ${summarize(cal)}` };
}

function summarize(xs) {
  const c = {};
  for (const x of xs) c[x] = (c[x] ?? 0) + 1;
  return Object.entries(c).map(([kk, v]) => `${v}x ${kk}`).join(', ');
}

const POLICIES = {
  rules: (r) => RULES_DECISION[r.rules],
  'jev-raw': (r, p) => thresholdDecision(p, DEFAULT_THRESHOLDS),
  'jev+floor': (r, p) => decide(p, { overrides: r.overrides, rulesVerdict: r.rules, calibratedOnRealData: true }).decision,
  'jev-shipped': (r, p) => decide(p, { overrides: r.overrides, rulesVerdict: r.rules, calibratedOnRealData: false }).decision,
};
const DEC = ['ALLOW', 'MANUAL_REVIEW', 'BLOCK'];
const pct = (a, b) => (b ? `${((100 * a) / b).toFixed(1)}%` : '-');
const pad = (s, n) => String(s).padEnd(n);
const lpad = (s, n) => String(s).padStart(n);

function confusion(decisions) {
  const m = { malicious: { ALLOW: 0, MANUAL_REVIEW: 0, BLOCK: 0 }, benign: { ALLOW: 0, MANUAL_REVIEW: 0, BLOCK: 0 } };
  rows.forEach((r, i) => { m[r.label][decisions[i]]++; });
  return m;
}

function printPolicies(title, p) {
  console.log(`\n### ${title}\n`);
  console.log(`${pad('policy', 12)} ${pad('truth', 10)} ${lpad('ALLOW', 6)} ${lpad('REVIEW', 7)} ${lpad('BLOCK', 6)}   key rates`);
  for (const [name, fn] of Object.entries(POLICIES)) {
    const dec = rows.map((r, i) => fn(r, p[i]));
    const m = confusion(dec);
    const nm = y.filter((v) => v).length;
    const nb = y.length - nm;
    for (const truth of ['malicious', 'benign']) {
      const c = m[truth];
      const rate = truth === 'malicious'
        ? `missed (ALLOW) ${pct(c.ALLOW, nm)}, blocked ${pct(c.BLOCK, nm)}`
        : `false BLOCK ${pct(c.BLOCK, nb)}, auto-ALLOW ${pct(c.ALLOW, nb)}`;
      console.log(`${pad(truth === 'malicious' ? name : '', 12)} ${pad(truth, 10)} ${lpad(c.ALLOW, 6)} ${lpad(c.MANUAL_REVIEW, 7)} ${lpad(c.BLOCK, 6)}   ${rate}`);
    }
    const reviews = m.malicious.MANUAL_REVIEW + m.benign.MANUAL_REVIEW;
    console.log(`${pad('', 12)} ${pad('', 10)} review load ${pct(reviews, rows.length)}`);
  }
  console.log(`\nJev probability: Brier ${brier(p, y).toFixed(4)}  ECE(10 bins) ${ece(p, y).toFixed(4)}  (rules: no probability, by design)`);
  console.log('reliability (bin: n, mean p, fraction malicious):');
  for (const b of reliabilityBins(p, y, 10)) {
    if (b.n) console.log(`  ${b.lo.toFixed(1)}-${b.hi.toFixed(1)}: ${lpad(b.n, 3)}  ${b.meanP.toFixed(3)}  ${b.fracPositive.toFixed(3)}`);
  }
}

function printProfiles(cv, lopo) {
  console.log('\n### Per profile (decision counts A/R/B = ALLOW/REVIEW/BLOCK; mean p)\n');
  console.log(`${pad('profile', 34)} ${pad('label', 9)} ${lpad('n', 3)}  ${pad('rules A/R/B', 12)} ${pad('jev+floor CV', 13)} ${pad('jev+floor LOPO', 15)} ${lpad('p CV', 6)} ${lpad('p LOPO', 7)}`);
  const groups = [...new Set(rows.map(groupOf))];
  for (const g of groups) {
    const idx = rows.map((r, i) => [r, i]).filter(([r]) => groupOf(r) === g).map(([, i]) => i);
    const counts = (fn, p) => {
      const c = { ALLOW: 0, MANUAL_REVIEW: 0, BLOCK: 0 };
      for (const i of idx) c[fn(rows[i], p?.[i])]++;
      return `${c.ALLOW}/${c.MANUAL_REVIEW}/${c.BLOCK}`;
    };
    const mean = (p) => (idx.reduce((s, i) => s + p[i], 0) / idx.length).toFixed(3);
    console.log(`${pad(g, 34)} ${pad(rows[idx[0]].label, 9)} ${lpad(idx.length, 3)}  ${pad(counts(POLICIES.rules), 12)} ${pad(counts(POLICIES['jev+floor'], cv), 13)} ${pad(counts(POLICIES['jev+floor'], lopo), 15)} ${lpad(mean(cv), 6)} ${lpad(mean(lopo), 7)}`);
  }
}

function sensitivity() {
  console.log('\n### L2 sensitivity (10-fold CV Brier; default l2 = 0.05; chosen before looking, not tuned on this table)\n');
  for (const l2 of [0.005, 0.02, 0.05, 0.2]) {
    const folds = stratifiedFolds(y, k, 'jev-eval-folds-v1');
    const p = new Array(rows.length);
    for (let f = 0; f < k; f++) {
      const w = trainJev(rows.filter((_, i) => folds[i] !== f), { train: { l2 } });
      rows.forEach((_, i) => { if (folds[i] === f) p[i] = predict(w, X[i]); });
    }
    console.log(`  l2=${pad(l2, 6)} Brier ${brier(p, y).toFixed(4)}  ECE ${ece(p, y).toFixed(4)}`);
  }
}

const t0 = Date.now();
const bySource = summarize(rows.map((r) => `${r.source}/${r.label}`));
console.log(`## jev:eval on ${dataPath.replace(new URL('..', import.meta.url).pathname, '')}`);
console.log(`rows: ${rows.length} (${bySource}); features: ${FEATURE_NAMES.length}; thresholds tAllow=${DEFAULT_THRESHOLDS.tAllow} tBlock=${DEFAULT_THRESHOLDS.tBlock}`);
const cv = crossValidate();
const lopo = leaveOneProfileOut();
printPolicies(`Protocol 1: ${cv.note}`, cv.p);
printPolicies(`Protocol 2: ${lopo.note}`, lopo.p);
printProfiles(cv.p, lopo.p);
sensitivity();

const fixtures = rows.map((r, i) => [r, i]).filter(([r]) => r.source === 'fixture');
if (fixtures.length) {
  console.log('\n### Real fixture runs (sandbox + strace), scored by models that did not see them\n');
  for (const [r, i] of fixtures) {
    console.log(`  ${pad(r.id, 30)} ${pad(r.label, 9)} rules=${pad(r.rules, 10)} p(CV)=${cv.p[i].toFixed(3)} -> ${POLICIES['jev+floor'](r, cv.p[i])}   p(LOPO)=${lopo.p[i].toFixed(3)} -> ${POLICIES['jev+floor'](r, lopo.p[i])}`);
  }
}
console.log(`\n(${((Date.now() - t0) / 1000).toFixed(1)} s)`);
