// Stage 8b, the Jev judge. Run with: npm test
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { applyCalibration, brier, calibrationGuard, ece, fitIsotonic, fitPlatt, reliabilityBins } from '../src/jev/calibrate.js';
import { readJsonl, rowFromInputs, syntheticRows, writeJsonl } from '../src/jev/dataset.js';
import { extractFeatures, FEATURE_NAMES, FEATURE_VERSION, vectorFromNamed } from '../src/jev/features.js';
import { jevJudge, loadWeights, renderJev } from '../src/jev/jev.js';
import { logit, predictRaw, sigmoid, trainLogistic } from '../src/jev/model.js';
import { decide, DEFAULT_THRESHOLDS, hardOverrides, thresholdDecision } from '../src/jev/thresholds.js';
import { trainJev } from '../src/jev/train.js';
import { JEV_SHAPE } from '../src/jev/types.js';
import { VERDICT_SHAPE } from '../src/verdict/types.js';
import { judge } from '../src/verdict/verdict.js';

// ---- Evidence builders (same style as test/verdict.test.js) ----
const S = 'lifecycle:evil:postinstall';
const proc = (o = {}) => ({ pid: 1, ppid: null, origin: S, exe: '/bin/sh', argv: ['sh', '-c', 'x'], startMs: 0, exitMs: 1, exitCode: 0, signal: null, ...o });
const file = (o = {}) => ({ origin: S, op: 'read', path: '/x', category: 'other', ok: true, count: 1, pids: [1], firstMs: 0, ...o });
const net = (o = {}) => ({ origin: S, kind: 'connect', family: 'AF_INET', protocol: 'tcp', address: '192.0.2.1', port: 443, ok: false, count: 1, pids: [1], firstMs: 0, ...o });
const dns = (o = {}) => ({ origin: S, name: 'x.invalid', qtype: 'A', resolver: '127.0.0.53:53', ok: true, count: 1, pids: [1], firstMs: 0, ...o });
const evidence = (o = {}) => ({ source: 'install', traceScope: 'scripts', processes: [proc()], files: [], network: [], dns: [], stats: { rawLines: 10, unparsedLines: 0, unparsedSamples: [], parsedEvents: 5, threadsFolded: 0, execFailures: 0 }, ...o });
const hostile = () => evidence({
  processes: [proc({ pid: 1 }), proc({ pid: 2, ppid: 1, exe: '/usr/bin/node' }), proc({ pid: 3, ppid: 2, exe: '/usr/bin/id' })],
  files: [file({ path: '/w/home/.ssh/id_rsa', tags: ['credentials'], ok: false, category: 'scratch' }), file({ op: 'write', path: '/w/home/.bashrc', tags: ['persistence'], category: 'scratch' })],
  network: [net()], dns: [dns()],
});
const benign = () => evidence({ processes: [proc({ pid: 1 }), proc({ pid: 2, ppid: 1, exe: '/usr/bin/node' })] });
const get = (fx, name) => fx.values[FEATURE_NAMES.indexOf(name)];

// Weights with a chosen bias and every feature weight zero, so a test controls p exactly.
const flatWeights = (bias, extra = {}) => ({
  id: 'test', trainedOn: 'nothing', samples: 0, featureVersion: FEATURE_VERSION, featureNames: [...FEATURE_NAMES],
  weights: Object.fromEntries(FEATURE_NAMES.map((n) => [n, 0])), bias, calibration: null, calibrationNote: 'test', calibratedOnRealData: true, ...extra,
});

// ---- features ---------------------------------------------------------------------------------
test('feature vector: fixed length, unique stable names, same order as the shipped weights', () => {
  assert.equal(FEATURE_NAMES.length, 65);
  assert.equal(new Set(FEATURE_NAMES).size, FEATURE_NAMES.length);
  assert.deepEqual(FEATURE_NAMES.slice(0, 6), ['missing_install', 'missing_exercise', 'missing_rules', 'missing_metadata', 'missing_claims', 'missing_compare']);
  assert.equal(FEATURE_NAMES.at(-1), 'cmp_high_findings');
  for (const inputs of [{}, { installEvidence: hostile() }]) assert.equal(extractFeatures(inputs).values.length, FEATURE_NAMES.length);
  const shipped = JSON.parse(readFileSync(new URL('../src/jev/weights.json', import.meta.url), 'utf8'));
  assert.deepEqual(shipped.featureNames, [...FEATURE_NAMES], 'weights.json was trained on a different feature list: retrain');
  assert.throws(() => { FEATURE_NAMES.push('x'); }, TypeError, 'FEATURE_NAMES is frozen');
});

test('missing inputs are flagged, not silently zero-filled', () => {
  const none = extractFeatures({});
  assert.deepEqual(none.missing, ['installEvidence', 'exerciseEvidence', 'rulesVerdict', 'metadata', 'claims', 'comparison']);
  for (const n of FEATURE_NAMES) assert.equal(get(none, n), n.startsWith('missing_') ? 1 : 0, n);

  const some = extractFeatures({ installEvidence: benign(), rulesVerdict: judge(benign()) });
  assert.equal(get(some, 'missing_install'), 0);
  assert.equal(get(some, 'missing_rules'), 0);
  assert.equal(get(some, 'missing_exercise'), 1);
  // An empty exercise run is different from no exercise run.
  const ran = extractFeatures({ exerciseEvidence: { ...benign(), source: 'exercise', processes: [] } });
  assert.equal(get(ran, 'missing_exercise'), 0);
});

test('evidence in the wrong slot is refused instead of quietly producing zeros', () => {
  assert.throws(() => extractFeatures({ installEvidence: { ...benign(), source: 'exercise' } }), /source 'exercise', expected 'install'/);
});

test('behavior features: hostile run lights up the right counts; npm baseline is ignored', () => {
  const fx = extractFeatures({ installEvidence: hostile() });
  assert.equal(get(fx, 'install_cred_attempts'), Math.log1p(1));
  assert.equal(get(fx, 'install_persistence_writes'), Math.log1p(1));
  assert.equal(get(fx, 'install_net_connects'), Math.log1p(1));
  assert.equal(get(fx, 'install_dns_names'), Math.log1p(1));
  assert.equal(get(fx, 'install_recon_procs'), Math.log1p(1));
  const npmOnly = extractFeatures({ installEvidence: evidence({ processes: [], files: [file({ origin: 'npm', path: '/h/.npmrc', tags: ['credentials'] })] }) });
  assert.equal(get(npmOnly, 'install_cred_attempts'), 0, "npm's own reads are baseline, as in the rules judge");
});

test('~/.npmrc alone counts as a credential attempt but not as cred_non_npmrc', () => {
  const fx = extractFeatures({ installEvidence: evidence({ files: [file({ path: '/w/home/.npmrc', tags: ['credentials'], ok: false })] }) });
  assert.ok(get(fx, 'install_cred_attempts') > 0);
  assert.equal(get(fx, 'install_cred_non_npmrc'), 0);
});

test('exec_from_temp: a dropper in /tmp counts; node under ~/.nvm and binaries in node_modules do not (regression)', () => {
  const ev = evidence({ processes: [
    proc({ pid: 2, exe: '/home/u/.nvm/versions/node/v24/bin/node' }),
    proc({ pid: 3, exe: '/tmp/taster-install-X/install/node_modules/esbuild/bin/esbuild' }),
  ] });
  assert.equal(get(extractFeatures({ installEvidence: ev }), 'install_exec_from_temp'), 0);
  ev.processes.push(proc({ pid: 4, exe: '/tmp/.x/payload' }));
  assert.equal(get(extractFeatures({ installEvidence: ev }), 'install_exec_from_temp'), Math.log1p(1));
});

test('exercise features count the test program, not install scripts', () => {
  const ex = { ...evidence(), source: 'exercise', processes: [proc({ origin: 'exercise' })], files: [file({ origin: 'exercise:7', path: '/w/home/.aws/credentials', tags: ['credentials'] })] };
  const fx = extractFeatures({ exerciseEvidence: ex });
  assert.equal(get(fx, 'exercise_cred_attempts'), Math.log1p(1));
  assert.equal(get(fx, 'install_cred_attempts'), 0);
});

test('vectorFromNamed refuses a row with missing or unknown feature names', () => {
  const byName = extractFeatures({}).byName;
  assert.deepEqual(vectorFromNamed(byName), extractFeatures({}).values);
  const { missing_install, ...short } = byName;
  assert.throws(() => vectorFromNamed(short), /missing \[missing_install\]/);
  assert.throws(() => vectorFromNamed({ ...byName, extra: 1 }), /unknown \[extra\]/);
});

// ---- model --------------------------------------------------------------------------------------
test('logistic regression learns a separable toy set, with weights of the right sign', () => {
  // y = 1 exactly when x0 > x1; x2 is noise
  const X = [];
  const y = [];
  for (let i = 0; i < 40; i++) {
    const a = (i * 7) % 10 / 10;
    const b = (i * 3) % 10 / 10 + 0.05;
    X.push([a, b, (i % 4) / 4]); y.push(a > b ? 1 : 0);
  }
  const m = trainLogistic(X, y, { l2: 0.001, epochs: 20000, learningRate: 1 });
  const correct = X.filter((x, i) => (predictRaw(m, x) >= 0.5 ? 1 : 0) === y[i]).length;
  assert.equal(correct, X.length);
  assert.ok(m.weights[0] > 0 && m.weights[1] < 0, `weights ${m.weights}`);
  assert.ok(Math.abs(m.weights[2]) < Math.abs(m.weights[0]) / 3, 'noise feature gets a small weight');
});

test('training is deterministic: same rows + same seed give identical weights', () => {
  const rows = syntheticRows('test-seed').slice(0, 120);
  assert.deepEqual(trainJev(rows), trainJev(rows));
  const X = [[0, 1], [1, 0], [1, 1], [0, 0]];
  const y = [0, 1, 1, 0];
  const a = trainLogistic(X, y, { seed: 'a', epochs: 5 });
  const b = trainLogistic(X, y, { seed: 'b', epochs: 5 });
  assert.notDeepEqual(a.weights, b.weights, 'the seed really drives the initial weights');
});

test('sigmoid does not overflow on huge scores', () => {
  assert.ok(sigmoid(1e6) > 0.999 && sigmoid(1e6) <= 1);
  assert.ok(sigmoid(-1e6) >= 0 && sigmoid(-1e6) < 1e-10);
});

// ---- calibration ----------------------------------------------------------------------------------
test('Platt scaling is monotone and stays finite on perfectly separated scores', () => {
  const s = [-3, -2, -1.5, -1, -0.5, 0.5, 1, 1.5, 2, 3];
  const y = [0, 0, 0, 0, 0, 1, 1, 1, 1, 1];
  const cal = fitPlatt(s, y);
  assert.ok(Number.isFinite(cal.a) && Number.isFinite(cal.b) && cal.a > 0, JSON.stringify(cal));
  const ps = [-5, -1, 0, 1, 5].map((z) => applyCalibration(cal, z));
  for (let i = 1; i < ps.length; i++) assert.ok(ps[i] > ps[i - 1], `not monotone: ${ps}`);
  assert.ok(ps[0] > 0 && ps.at(-1) < 1, 'target smoothing keeps it off exactly 0 and 1');
});

test('Platt refuses to flip a model whose held-out scores point the wrong way', () => {
  const cal = fitPlatt([-2, -1, 1, 2, -1.5, 1.5], [1, 1, 0, 0, 1, 0]);
  assert.match(cal.rejected, /not positive/);
  assert.equal(applyCalibration({ method: 'platt', a: cal.a, b: cal.b }, 0.7), sigmoid(0.7));
});

test('isotonic calibration is non-decreasing', () => {
  const p = [0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8];
  const y = [0, 1, 0, 0, 1, 0, 1, 1];
  const cal = fitIsotonic(p, y);
  for (let i = 1; i < cal.y.length; i++) assert.ok(cal.y[i] >= cal.y[i - 1]);
  const out = [0.05, 0.25, 0.45, 0.65, 0.95].map((q) => applyCalibration(cal, Math.log(q / (1 - q))));
  for (let i = 1; i < out.length; i++) assert.ok(out[i] >= out[i - 1], `${out}`);
});

test('small-sample guard: no calibration on a handful of rows', () => {
  assert.equal(calibrationGuard([0, 1, 0, 1, 1]).ok, false);
  assert.match(calibrationGuard(new Array(40).fill(0).map((_, i) => (i < 38 ? 0 : 1))).reason, /need >= 5 of each class/);
  assert.equal(calibrationGuard(new Array(40).fill(0).map((_, i) => i % 2)).ok, true);
  assert.equal(calibrationGuard(new Array(40).fill(0).map((_, i) => i % 2), 'isotonic').ok, false);
  const w = trainJev(syntheticRows().slice(0, 10).concat(syntheticRows().slice(-10)));
  assert.equal(w.calibration, null);
  assert.match(w.calibrationNote, /not calibrated/);
});

test('Brier, reliability bins and ECE on known numbers', () => {
  assert.equal(brier([1, 0], [1, 0]), 0);
  assert.equal(brier([0.5, 0.5], [1, 0]), 0.25);
  const bins = reliabilityBins([0.05, 0.15, 0.95, 0.95], [0, 0, 1, 0], 10);
  assert.equal(bins[9].n, 2);
  assert.equal(bins[9].fracPositive, 0.5);
  assert.ok(Math.abs(ece([0.9, 0.9], [1, 0]) - 0.4) < 1e-12);
  assert.equal(ece([1, 0], [1, 0]), 0);
});

// ---- thresholds and overrides -----------------------------------------------------------------------
test('thresholds: BLOCK at or above tBlock, ALLOW at or below tAllow, review in between', () => {
  const t = DEFAULT_THRESHOLDS;
  assert.equal(thresholdDecision(t.tBlock, t), 'BLOCK');
  assert.equal(thresholdDecision(t.tAllow, t), 'ALLOW');
  assert.equal(thresholdDecision((t.tAllow + t.tBlock) / 2, t), 'MANUAL_REVIEW');
  assert.ok(t.tAllow <= 0.05 && t.tBlock >= 0.9, 'defaults are conservative about ALLOW');
  assert.throws(() => thresholdDecision(0.5, { tAllow: 0.6, tBlock: 0.4 }), /tAllow < tBlock/);
  assert.throws(() => thresholdDecision(NaN), /finite/);
});

test('HARD OVERRIDE: a rules HIGH finding is never ALLOW, whatever the model says', () => {
  const ev = hostile();
  const v = judge(ev);
  assert.equal(v.verdict, 'MALICIOUS');
  // A model that is (wrongly) certain everything is benign: p is about 1e-9.
  for (const calibratedOnRealData of [true, false]) {
    const r = jevJudge({ installEvidence: ev }, { weights: flatWeights(-20, { calibratedOnRealData }) });
    assert.ok(r.pMalicious < 1e-6);
    assert.notEqual(r.decision, 'ALLOW');
    assert.equal(r.decision, 'MANUAL_REVIEW');
    assert.ok(r.notes.some((n) => /override: .*rules HIGH finding: CRED_ACCESS/.test(n)), r.notes.join('\n'));
  }
});

test('HARD OVERRIDE: CLAIM_CONTRADICTED, INJECTION_ATTEMPT, injection markers and metadata HIGH each forbid ALLOW', () => {
  const base = { installEvidence: benign() };
  const cmp = (rule) => ({ package: { name: 'p', version: '1' }, explained: [], unexplained: [], contradicted: [], unobserved: [], findings: [{ rule, severity: 'HIGH', origin: 'compare', summary: '', evidence: [] }] });
  const cases = {
    contradicted: { comparison: cmp('CLAIM_CONTRADICTED') },
    injection: { comparison: cmp('INJECTION_ATTEMPT') },
    markers: { claims: { statements: [], injectionSignals: [{ file: 'README.md', pattern: 'ignore previous instructions' }] } },
    metadata: { metadata: { findings: [{ rule: 'TYPOSQUAT', severity: 'HIGH' }], signals: {} } },
  };
  const w = flatWeights(-20);
  assert.equal(jevJudge(base, { weights: w }).decision, 'ALLOW', 'control: a clean benign run with p ~ 0 is ALLOW');
  for (const [name, extra] of Object.entries(cases)) {
    assert.equal(hardOverrides({ ...base, ...extra }).length, 1, name);
    assert.equal(jevJudge({ ...base, ...extra }, { weights: w }).decision, 'MANUAL_REVIEW', name);
  }
  // A MEDIUM comparison finding alone is not on the floor list.
  assert.deepEqual(hardOverrides({ comparison: cmp('UNDECLARED_NETWORK') }), []);
});

test('overrides only raise: a confident BLOCK stays BLOCK, and the floor alone never produces BLOCK', () => {
  assert.equal(decide(0.99, { overrides: ['x'], rulesVerdict: 'MALICIOUS', calibratedOnRealData: true }).decision, 'BLOCK');
  assert.equal(decide(0.5, { overrides: ['x'], rulesVerdict: 'MALICIOUS', calibratedOnRealData: true }).decision, 'MANUAL_REVIEW');
});

test('placeholder weights may only agree with the rules or ask for review (principle 7)', () => {
  // rules SAFE, model very sure it is malicious
  const sure = flatWeights(20, { calibratedOnRealData: false });
  const r = jevJudge({ installEvidence: benign() }, { weights: sure });
  assert.equal(r.rules.verdict, 'SAFE');
  assert.equal(r.decision, 'MANUAL_REVIEW');
  assert.ok(r.notes.some((n) => /placeholder weights: Jev says BLOCK but the rules say SAFE/.test(n)));
  // once trained on real data, the same score blocks
  assert.equal(jevJudge({ installEvidence: benign() }, { weights: { ...sure, calibratedOnRealData: true } }).decision, 'BLOCK');
  // agreement passes through
  assert.equal(jevJudge({ installEvidence: hostile() }, { weights: sure }).decision, 'BLOCK');
});

test('placeholder weights: an UNSURE Jev defers to the rules; only a confident disagreement asks for review', () => {
  const band = 0.4; // between tAllow 0.05 and tBlock 0.90
  const opts = (rulesVerdict, extra = {}) => ({ rulesVerdict, calibratedOnRealData: false, ...extra });
  // unsure + rules SAFE: ALLOW (the review band of an uncalibrated model is not a signal)
  const safe = decide(band, opts('SAFE'));
  assert.equal(safe.byThreshold, 'MANUAL_REVIEW');
  assert.equal(safe.decision, 'ALLOW');
  assert.ok(safe.notes.some((n) => /Jev is unsure .* defers to the rules \(SAFE, ALLOW\)/.test(n)), safe.notes.join('\n'));
  // unsure + rules MALICIOUS: BLOCK; unsure + SUSPICIOUS: review
  assert.equal(decide(band, opts('MALICIOUS')).decision, 'BLOCK');
  assert.equal(decide(band, opts('SUSPICIOUS')).decision, 'MANUAL_REVIEW');
  // confident disagreement in either direction: review
  assert.equal(decide(0.99, opts('SAFE')).decision, 'MANUAL_REVIEW');
  assert.equal(decide(0.01, opts('MALICIOUS')).decision, 'MANUAL_REVIEW');
  assert.equal(decide(0.99, opts('SUSPICIOUS')).decision, 'MANUAL_REVIEW');
  // the floor still has the last word: deferring to SAFE rules cannot ALLOW past an override
  const floored = decide(band, opts('SAFE', { overrides: ['comparison finding: INJECTION_ATTEMPT'] }));
  assert.equal(floored.decision, 'MANUAL_REVIEW');
  assert.ok(floored.notes.some((n) => /override: deferring to the rules gave ALLOW/.test(n)), floored.notes.join('\n'));
  // calibrated weights: the band is honored as is
  assert.equal(decide(band, { rulesVerdict: 'SAFE', calibratedOnRealData: true }).decision, 'MANUAL_REVIEW');
});

// ---- the JevResult contract ------------------------------------------------------------------------------
test('JevResult has exactly the documented shape, carries a real Verdict, and survives JSON', () => {
  const r = jevJudge({ installEvidence: hostile() });
  assert.deepEqual(Object.keys(r).sort(), [...JEV_SHAPE.top].sort());
  assert.ok(r.label === 'SAFE' || r.label === 'MALICIOUS');
  assert.ok(['ALLOW', 'BLOCK', 'MANUAL_REVIEW'].includes(r.decision));
  assert.ok(r.pMalicious >= 0 && r.pMalicious <= 1);
  assert.equal(r.confidence, Math.max(r.pMalicious, 1 - r.pMalicious));
  assert.equal(r.label, r.pMalicious >= 0.5 ? 'MALICIOUS' : 'SAFE');
  assert.deepEqual(Object.keys(r.model).sort(), ['id', 'samples', 'trainedOn']);
  assert.deepEqual(Object.keys(r.rules).sort(), [...VERDICT_SHAPE.top].sort());
  assert.ok(r.explanation.length > 0);
  for (const e of r.explanation) {
    assert.deepEqual(Object.keys(e).sort(), ['contribution', 'name', 'value', 'weight']);
    assert.ok(FEATURE_NAMES.includes(e.name));
    assert.ok(Math.abs(e.contribution - e.value * e.weight) < 1e-3);
  }
  const mags = r.explanation.map((e) => Math.abs(e.contribution));
  assert.deepEqual(mags, [...mags].sort((a, b) => b - a), 'sorted by size of contribution');
  assert.deepEqual(JSON.parse(JSON.stringify(r)), r);
});

test('notes say which stages were missing and that the weights are a placeholder', () => {
  const r = jevJudge({ installEvidence: benign() });
  assert.ok(r.notes.some((n) => /no exercise run/.test(n)));
  assert.ok(r.notes.some((n) => /rules verdict computed here/.test(n)));
  assert.ok(r.notes.some((n) => /placeholder/.test(n)));
});

test('jevJudge refuses to judge without any behavior evidence', () => {
  assert.throws(() => jevJudge({ metadata: { findings: [], signals: {} } }), /need installEvidence or rulesVerdict/);
});

test('loadWeights refuses weights trained on a different feature list', () => {
  const w = flatWeights(0);
  assert.throws(() => loadWeights({ ...w, featureNames: [...FEATURE_NAMES].reverse() }), /order matters/);
  assert.throws(() => loadWeights({ ...w, featureVersion: 'v0' }), /retrain/);
  assert.throws(() => loadWeights({ ...w, weights: { ...w.weights, rules_high: NaN } }), /rules_high/);
});

test('shipped weights load, are labeled as a placeholder, and say what they were trained on', () => {
  const w = loadWeights();
  assert.equal(w.calibratedOnRealData, false);
  assert.match(w.card, /PLACEHOLDER/);
  assert.match(w.trainedOn, /fixture/);
  assert.match(w.trainedOn, /synthetic/);
  for (const k of ['id', 'trainedOn', 'samples', 'date']) assert.ok(w[k], k);
});

test('renderJev shows the decision, p, confidence and signed reasons', () => {
  const text = renderJev(jevJudge({ installEvidence: hostile() }));
  assert.match(text, /^JEV: (ALLOW|BLOCK|MANUAL_REVIEW)/);
  assert.match(text, /p\(malicious\) = 0\.\d{3}/);
  assert.match(text, /top reasons/);
  assert.match(text, /rules baseline: MALICIOUS/);
});

// ---- dataset ------------------------------------------------------------------------------------------------
test('rowFromInputs writes the documented row format, and JSONL round-trips', () => {
  const row = rowFromInputs({ id: 'x', label: 'malicious', source: 'eval', inputs: { installEvidence: hostile() } });
  assert.deepEqual(Object.keys(row).sort(), ['featureVersion', 'features', 'id', 'label', 'missing', 'overrides', 'profile', 'rules', 'source']);
  assert.equal(row.rules, 'MALICIOUS');
  assert.deepEqual(Object.keys(row.features), [...FEATURE_NAMES]);
  assert.throws(() => rowFromInputs({ id: 'y', label: 'bad', source: 'eval', inputs: { installEvidence: hostile() } }), /label/);
  const p = join(mkdtempSync(join(tmpdir(), 'jev-')), 'rows.jsonl');
  writeJsonl(p, [row]);
  assert.deepEqual(readJsonl(p), [row]);
  writeFileSync(p, JSON.stringify({ ...row, featureVersion: 'old' }) + '\n');
  assert.throws(() => readJsonl(p), /featureVersion old/);
});

test('synthetic rows are deterministic, labeled synthetic, and missingness does not depend on the label', () => {
  const a = syntheticRows();
  assert.deepEqual(a, syntheticRows());
  assert.ok(a.every((r) => r.source === 'synthetic' && r.profile.startsWith('synthetic:')));
  const rate = (label) => { const rs = a.filter((r) => r.label === label); return rs.filter((r) => r.features.missing_metadata).length / rs.length; };
  assert.ok(Math.abs(rate('malicious') - rate('benign')) < 0.15, `missing_metadata rate differs by label: ${rate('malicious')} vs ${rate('benign')}`);
});

test('the rules judge sees the synthetic profiles the way the profiles say (the generator is not hollow)', () => {
  const rows = syntheticRows();
  const rulesFor = (p) => [...new Set(rows.filter((r) => r.profile === `synthetic:${p}`).map((r) => r.rules))];
  assert.deepEqual(rulesFor('benign-npm-subcommand'), ['MALICIOUS'], 'the known ~/.npmrc false positive');
  assert.deepEqual(rulesFor('mal-cred-exfil'), ['MALICIOUS']);
  assert.deepEqual(rulesFor('mal-require-time'), ['SAFE'], 'install-time rules cannot see a require()-time attack');
  assert.deepEqual(rulesFor('benign-no-script'), ['SAFE']);
});

test('logit and predictRaw agree with the stored weights used by jevJudge', () => {
  const w = loadWeights();
  const m = { weights: FEATURE_NAMES.map((n) => w.weights[n]), bias: w.bias };
  const fx = extractFeatures({ installEvidence: hostile(), rulesVerdict: judge(hostile()) });
  const r = jevJudge({ installEvidence: hostile() }, { weights: { ...w, calibration: null } });
  assert.ok(Math.abs(predictRaw(m, fx.values) - r.pMalicious) < 1e-12);
  assert.ok(Number.isFinite(logit(m, fx.values)));
});
