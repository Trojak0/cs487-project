// Stage 8b (Jev), part 2: from numbers to a decision. The model (one dot product), the calibration map, the
// thresholds, the floor (explainable stages forbid ALLOW) and the placeholder guard (until the weights come from
// real labeled runs, Jev can only agree with the rules or ask for review, and its result is ADVISORY).
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { applyCalibration } from '../src/jev/calibrate.js';
import { extractFeatures, FEATURE_NAMES, FEATURE_VERSION } from '../src/jev/features.js';
import { DEFAULT_WEIGHTS_PATH, jevJudge, loadWeights, renderJev, resolveInputs } from '../src/jev/jev.js';
import { dot, sigmoid } from '../src/jev/model.js';
import { decide, DEFAULT_THRESHOLDS, hardOverrides, RULES_DECISION, thresholdDecision } from '../src/jev/thresholds.js';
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
const OK = { ok: true };
/** jevJudge with the rules verdict computed the way the pipeline's baseline would be (install scripts only here). */
const judgeJev = (inputs, opts) => jevJudge({ rulesVerdict: judge(inputs.installEvidence, OK), ...inputs }, opts);

// Weights with a chosen bias and every feature weight zero, so a test controls p exactly.
const flatWeights = (bias, extra = {}) => ({
  id: 'test', trainedOn: 'nothing', samples: 0, featureVersion: FEATURE_VERSION, featureNames: [...FEATURE_NAMES],
  weights: Object.fromEntries(FEATURE_NAMES.map((n) => [n, 0])), bias, calibration: null, calibrationNote: 'test', calibratedOnRealData: true, ...extra,
});
const logit = (p) => Math.log(p / (1 - p));
const finding = (rule, severity) => ({ rule, severity, origin: 'x', summary: 's', evidence: [] });

// ---- the model ----------------------------------------------------------------------------------
test('model: a dot product, and a sigmoid that is 0.5 at 0, monotone, and does not overflow on huge scores', () => {
  assert.equal(dot([1, 2, 3], [4, 5, 6]), 32);
  assert.equal(dot([], []), 0);
  assert.equal(sigmoid(0), 0.5);
  assert.ok(sigmoid(1) > sigmoid(0) && sigmoid(0) > sigmoid(-1));
  assert.ok(Math.abs(sigmoid(2) + sigmoid(-2) - 1) < 1e-12, 'symmetric');
  for (const z of [1e6, -1e6, Infinity, -Infinity]) assert.ok(Number.isFinite(sigmoid(z)) && sigmoid(z) >= 0 && sigmoid(z) <= 1, String(z));
  assert.ok(sigmoid(1e6) > 0.999999 && sigmoid(-1e6) < 1e-6);
  assert.ok(sigmoid(1e6) < 1 && sigmoid(-1e6) > 0, 'clamped: never exactly 0 or 1, so a log-loss stays finite');
});

test('calibration map: none is the raw sigmoid; Platt is sigmoid(a*score+b); isotonic is a step function; unknown refuses', () => {
  assert.equal(applyCalibration(null, 0.7), sigmoid(0.7));
  assert.equal(applyCalibration(undefined, 0.7), sigmoid(0.7));
  assert.equal(applyCalibration({ method: 'platt', a: 2, b: 1 }, 0.5), sigmoid(2));
  const iso = { method: 'isotonic', x: [0, 0.4, 0.8], y: [0.1, 0.5, 0.9] };
  assert.equal(applyCalibration(iso, logit(0.2)), 0.1);
  assert.equal(applyCalibration(iso, logit(0.4)), 0.5, 'a score exactly on a step takes that step');
  assert.equal(applyCalibration(iso, logit(0.95)), 0.9);
  assert.throws(() => applyCalibration({ method: 'magic' }, 0), /unknown calibration method magic/);
});

// ---- thresholds and decisions -------------------------------------------------------------------
test('thresholds: BLOCK at or above tBlock, ALLOW at or below tAllow, review in between; invalid settings refuse', () => {
  const t = DEFAULT_THRESHOLDS;
  assert.deepEqual({ ...t }, { tAllow: 0.05, tBlock: 0.9 });
  assert.ok(Object.isFrozen(t));
  assert.equal(thresholdDecision(t.tBlock, t), 'BLOCK');
  assert.equal(thresholdDecision(t.tBlock - 1e-9, t), 'MANUAL_REVIEW');
  assert.equal(thresholdDecision(t.tAllow, t), 'ALLOW');
  assert.equal(thresholdDecision(t.tAllow + 1e-9, t), 'MANUAL_REVIEW');
  assert.equal(thresholdDecision(0.5), 'MANUAL_REVIEW', 'defaults when none are given');
  assert.equal(thresholdDecision(0, { tAllow: 0, tBlock: 0.9 }), 'ALLOW', 'tAllow = 0 is a legal (never ALLOW unless p is 0) setting');
  assert.throws(() => thresholdDecision(0.5, { tAllow: 0.6, tBlock: 0.4 }), /tAllow < tBlock/);
  assert.throws(() => thresholdDecision(0.5, { tAllow: 0.5, tBlock: 0.5 }), /tAllow < tBlock/);
  assert.throws(() => thresholdDecision(0.5, { tAllow: -0.1, tBlock: 0.9 }), /tAllow < tBlock/);
  assert.throws(() => thresholdDecision(0.5, { tAllow: 0.1, tBlock: 1.1 }), /tAllow < tBlock/);
  assert.throws(() => thresholdDecision(NaN), /finite/);
  assert.throws(() => thresholdDecision(Infinity), /finite/);
});

test('the rules\' own decision in Jev\'s vocabulary', () => {
  assert.deepEqual({ ...RULES_DECISION }, { SAFE: 'ALLOW', SUSPICIOUS: 'MANUAL_REVIEW', MALICIOUS: 'BLOCK' });
});

const cmp = (rule, severity = 'HIGH') => ({ package: { name: 'p', version: '1' }, explained: [], unexplained: [], contradicted: [], unobserved: [], findings: [finding(rule, severity)] });

test('the floor: each explainable red flag is named as a reason; a MEDIUM one and an empty input are not', () => {
  assert.deepEqual(hardOverrides(), []);
  assert.deepEqual(hardOverrides({}), []);
  assert.deepEqual(hardOverrides({ rulesVerdict: { findings: [finding('X', 'HIGH'), finding('X', 'HIGH'), finding('Y', 'MEDIUM')] } }), ['rules HIGH finding: X'], 'deduplicated, MEDIUM ignored');
  assert.deepEqual(hardOverrides({ metadata: { findings: [finding('TYPOSQUAT', 'HIGH')] } }), ['metadata HIGH finding: TYPOSQUAT']);
  assert.deepEqual(hardOverrides({ comparison: cmp('CLAIM_CONTRADICTED') }), ['comparison finding: CLAIM_CONTRADICTED']);
  assert.deepEqual(hardOverrides({ comparison: cmp('INJECTION_ATTEMPT') }), ['comparison finding: INJECTION_ATTEMPT']);
  assert.deepEqual(hardOverrides({ comparison: cmp('UNDECLARED_NETWORK', 'MEDIUM') }), [], 'a MEDIUM comparison finding is not on the floor list');
  assert.deepEqual(hardOverrides({ claims: { injectionSignals: [{ file: 'a', pattern: 'b' }, { file: 'c', pattern: 'd' }] } }), ['2 prompt-injection marker(s) in the package text']);
  assert.equal(hardOverrides({ rulesVerdict: { findings: [finding('X', 'HIGH')] }, metadata: { findings: [finding('T', 'HIGH')] }, claims: { injectionSignals: [{}] } }).length, 3);
});

test('decide: the floor raises ALLOW to review, never produces BLOCK, and a confident BLOCK stays BLOCK', () => {
  const cal = { calibratedOnRealData: true };
  const floored = decide(0.01, { ...cal, overrides: ['rules HIGH finding: X'], rulesVerdict: 'SAFE' });
  assert.equal(floored.byThreshold, 'ALLOW');
  assert.equal(floored.decision, 'MANUAL_REVIEW');
  assert.ok(floored.notes.some((n) => /override: Jev scored this ALLOW \(p=0\.010\).*rules HIGH finding: X.*raised to MANUAL_REVIEW/.test(n)), floored.notes.join('\n'));
  assert.equal(decide(0.99, { ...cal, overrides: ['x'], rulesVerdict: 'MALICIOUS' }).decision, 'BLOCK');
  assert.equal(decide(0.5, { ...cal, overrides: ['x'], rulesVerdict: 'MALICIOUS' }).decision, 'MANUAL_REVIEW', 'the floor alone never produces BLOCK');
  assert.equal(decide(0.01, { ...cal, rulesVerdict: 'SAFE' }).decision, 'ALLOW', 'no overrides: ALLOW stands');
  assert.deepEqual(decide(0.01, { ...cal, rulesVerdict: 'SAFE' }).notes, []);
});

test('placeholder guard: an UNSURE Jev defers to the rules; only a CONFIDENT disagreement asks for review', () => {
  const band = 0.4; // between tAllow 0.05 and tBlock 0.90
  const opts = (rulesVerdict, extra = {}) => ({ rulesVerdict, calibratedOnRealData: false, ...extra });
  const safe = decide(band, opts('SAFE'));
  assert.equal(safe.byThreshold, 'MANUAL_REVIEW');
  assert.equal(safe.decision, 'ALLOW', 'the review band of an uncalibrated model is not a signal');
  assert.ok(safe.notes.some((n) => /Jev is unsure .* defers to the rules \(SAFE, ALLOW\)/.test(n)), safe.notes.join('\n'));
  assert.equal(decide(band, opts('MALICIOUS')).decision, 'BLOCK');
  assert.equal(decide(band, opts('SUSPICIOUS')).decision, 'MANUAL_REVIEW');
  assert.deepEqual(decide(band, opts('SUSPICIOUS')).notes, [], 'unsure and the rules also say review: nothing was deferred, nothing to note');
  assert.equal(decide(0.99, opts('SAFE')).decision, 'MANUAL_REVIEW', 'confident BLOCK against rules SAFE');
  assert.equal(decide(0.01, opts('MALICIOUS')).decision, 'MANUAL_REVIEW', 'confident ALLOW against rules MALICIOUS');
  const flooredDisagree = decide(0.01, opts('MALICIOUS', { overrides: ['x'] }));
  assert.equal(flooredDisagree.decision, 'MANUAL_REVIEW');
  assert.ok(!flooredDisagree.notes.some((n) => /placeholder weights: Jev says/.test(n)), 'the floor had already raised it: the guard has nothing left to say');
  assert.equal(decide(0.99, opts('SUSPICIOUS')).decision, 'MANUAL_REVIEW');
  assert.equal(decide(0.99, opts('MALICIOUS')).decision, 'BLOCK', 'agreement passes through');
  assert.equal(decide(0.01, opts('SAFE')).decision, 'ALLOW', 'agreement passes through');
  const dis = decide(0.99, opts('SAFE'));
  assert.ok(dis.notes.some((n) => /placeholder weights: Jev says BLOCK but the rules say SAFE \(ALLOW\)/.test(n)), dis.notes.join('\n'));
  // the floor still has the last word: deferring to SAFE rules cannot ALLOW past an override
  const floored = decide(band, opts('SAFE', { overrides: ['comparison finding: INJECTION_ATTEMPT'] }));
  assert.equal(floored.decision, 'MANUAL_REVIEW');
  assert.ok(floored.notes.some((n) => /override: deferring to the rules gave ALLOW/.test(n)), floored.notes.join('\n'));
  // calibrated weights: the band is honored as is
  assert.equal(decide(band, { rulesVerdict: 'SAFE', calibratedOnRealData: true }).decision, 'MANUAL_REVIEW');
  // no rules verdict given: the guard has nothing to compare with and does not invent a decision
  assert.equal(decide(0.99, { calibratedOnRealData: false }).decision, 'BLOCK');
});

// ---- weights ---------------------------------------------------------------------------------------
test('loadWeights accepts an object, a path or a URL, and refuses anything that would silently misalign', () => {
  assert.equal(loadWeights(flatWeights(0)).id, 'test');
  assert.equal(loadWeights(DEFAULT_WEIGHTS_PATH).featureVersion, FEATURE_VERSION);
  assert.equal(loadWeights(DEFAULT_WEIGHTS_PATH.pathname).featureVersion, FEATURE_VERSION);
  const w = flatWeights(0);
  assert.throws(() => loadWeights(null), /not an object/);
  assert.throws(() => loadWeights(5), /not an object/);
  for (const k of ['id', 'trainedOn', 'samples', 'featureVersion', 'featureNames', 'weights', 'bias']) {
    const { [k]: _gone, ...rest } = w;
    assert.throws(() => loadWeights(rest), new RegExp(`missing field '${k}'`), k);
  }
  assert.throws(() => loadWeights({ ...w, featureVersion: 'v0' }), /does not match code.*retrain/);
  assert.throws(() => loadWeights({ ...w, featureNames: [...FEATURE_NAMES].reverse() }), /order matters/);
  assert.throws(() => loadWeights({ ...w, featureNames: FEATURE_NAMES.slice(1) }), /featureNames differ/);
  assert.throws(() => loadWeights({ ...w, featureNames: FEATURE_NAMES.slice(0, -1) }), /featureNames differ/, 'a prefix of the list is still a different list');
  assert.throws(() => loadWeights({ ...w, weights: { ...w.weights, rules_high: NaN } }), /weight for rules_high/);
  assert.throws(() => loadWeights({ ...w, weights: { ...w.weights, rules_high: undefined } }), /weight for rules_high/);
  assert.throws(() => loadWeights({ ...w, bias: NaN }), /bias/);
  assert.throws(() => loadWeights({ ...w, bias: Infinity }), /bias/);
});

test('the shipped weights load, match the feature list, are labeled a placeholder and say what they were trained on', () => {
  const w = loadWeights();
  assert.deepEqual(w.featureNames, [...FEATURE_NAMES], 'weights.json was trained on a different feature list: retrain');
  assert.equal(w.calibratedOnRealData, false);
  assert.match(w.card, /PLACEHOLDER/);
  assert.match(w.trainedOn, /fixture/);
  assert.match(w.trainedOn, /synthetic/);
  for (const k of ['id', 'trainedOn', 'samples', 'date']) assert.ok(w[k], k);
  assert.deepEqual(w.thresholds, { tAllow: 0.05, tBlock: 0.9 });
});

// ---- the judgment ----------------------------------------------------------------------------------
test('jevJudge needs the rules verdict, and refuses one that says nothing was observed', () => {
  assert.throws(() => jevJudge({ installEvidence: benign() }), /need a rulesVerdict/);
  assert.throws(() => jevJudge({}), /need a rulesVerdict/);
  assert.throws(() => jevJudge({ rulesVerdict: { verdict: 'UNKNOWN', findings: [], notes: [] } }), /no behavior evidence/);
  assert.throws(() => jevJudge({ rulesVerdict: { verdict: 'SURPRISE', findings: [], notes: [] } }), /SAFE, SUSPICIOUS or MALICIOUS/);
  assert.throws(() => jevJudge({ rulesVerdict: 'SAFE' }), /SAFE, SUSPICIOUS or MALICIOUS/);
  assert.doesNotThrow(() => jevJudge({ rulesVerdict: { verdict: 'SAFE', findings: [], notes: [] } }));
  assert.deepEqual(resolveInputs({ rulesVerdict: { verdict: 'SAFE', findings: [] }, metadata: null }).inputs.metadata, null);
});

test('JevResult has exactly the documented shape, carries the real rules Verdict, and survives JSON', () => {
  const r = judgeJev({ installEvidence: hostile() });
  assert.deepEqual(Object.keys(r).sort(), [...JEV_SHAPE.top].sort());
  assert.ok(JEV_SHAPE.top.includes('advisory'));
  assert.ok(r.label === 'SAFE' || r.label === 'MALICIOUS');
  assert.ok(['ALLOW', 'BLOCK', 'MANUAL_REVIEW'].includes(r.decision));
  assert.ok(r.pMalicious >= 0 && r.pMalicious <= 1);
  assert.equal(r.confidence, Math.max(r.pMalicious, 1 - r.pMalicious));
  assert.equal(r.label, r.pMalicious >= 0.5 ? 'MALICIOUS' : 'SAFE');
  assert.deepEqual(Object.keys(r.model).sort(), ['id', 'samples', 'trainedOn']);
  assert.deepEqual(Object.keys(r.rules).sort(), [...VERDICT_SHAPE.top].sort());
  assert.equal(r.rules.verdict, 'MALICIOUS');
  assert.ok(r.explanation.length > 0 && r.explanation.length <= 6);
  for (const e of r.explanation) {
    assert.deepEqual(Object.keys(e).sort(), ['contribution', 'name', 'value', 'weight']);
    assert.ok(FEATURE_NAMES.includes(e.name));
    assert.notEqual(e.contribution, 0, 'zero contributions are left out');
    assert.ok(Math.abs(e.contribution - e.value * e.weight) < 1e-3);
    for (const x of [e.value, e.weight, e.contribution]) assert.equal(x, Math.round(x * 1e4) / 1e4, 'rounded to 4 decimals');
  }
  const mags = r.explanation.map((e) => Math.abs(e.contribution));
  assert.deepEqual(mags, [...mags].sort((a, b) => b - a), 'sorted by size of contribution');
  assert.deepEqual(JSON.parse(JSON.stringify(r)), r);
  assert.equal(judgeJev({ installEvidence: hostile() }, { topK: 2 }).explanation.length, 2);
});

test('the JevResult typedef documents exactly the fields the code returns', () => {
  const text = readFileSync(new URL('../src/jev/types.js', import.meta.url), 'utf8');
  const documented = [...text.matchAll(/@property \{[^}]*(?:\{[^}]*\}[^}]*)*\} (\w+)/g)].map((m) => m[1]);
  assert.deepEqual(documented.sort(), [...JEV_SHAPE.top].sort());
});

test('advisory: true while the weights are a placeholder, false once they were trained on real data; a note says what it means', () => {
  const placeholder = judgeJev({ installEvidence: benign() });
  assert.equal(placeholder.advisory, true);
  assert.ok(placeholder.notes.some((n) => /advisory: .*outcome.*ignores/i.test(n)), placeholder.notes.join('\n'));
  const trained = judgeJev({ installEvidence: benign() }, { weights: flatWeights(0, { calibratedOnRealData: true }) });
  assert.equal(trained.advisory, false);
  assert.ok(!trained.notes.some((n) => /advisory/i.test(n)));
  for (const v of [false, undefined, 'true', 1]) {
    assert.equal(judgeJev({ installEvidence: benign() }, { weights: flatWeights(0, { calibratedOnRealData: v }) }).advisory, true, `calibratedOnRealData=${String(v)} does not count as trained`);
  }
});

test('notes say which stages were missing, that the weights are a placeholder, and what the probability is', () => {
  const r = judgeJev({ installEvidence: benign() });
  for (const re of [/no exercise run/, /no metadata report/, /no claims:/, /no claims-vs-observed comparison/, /placeholder/]) assert.ok(r.notes.some((n) => re.test(n)), `${re}: ${r.notes.join('\n')}`);
  assert.ok(!r.notes.some((n) => /no install-run Evidence/.test(n)));
  assert.ok(judgeJev({ installEvidence: benign() }, { weights: flatWeights(0) }).notes.some((n) => /raw model output, not calibrated/.test(n)), 'no calibration map: the note says so');
  const full = judgeJev({ installEvidence: benign(), exerciseEvidence: { ...benign(), source: 'exercise' }, metadata: { findings: [], signals: {} }, claims: { statements: [], injectionSignals: [] }, comparison: cmp('X', 'LOW') }, { weights: flatWeights(0) });
  assert.ok(!full.notes.some((n) => /^no /.test(n)), full.notes.join('\n'));
});

test('the probability follows the weights and the calibration map; the decision follows the thresholds (opts > weights file > defaults)', () => {
  const ev = { installEvidence: benign() };
  assert.ok(Math.abs(judgeJev(ev, { weights: flatWeights(logit(0.1)) }).pMalicious - 0.1) < 1e-9);
  const cal = judgeJev(ev, { weights: flatWeights(0, { calibration: { method: 'platt', a: 2, b: 1 } }) });
  assert.ok(Math.abs(cal.pMalicious - sigmoid(1)) < 1e-12);
  assert.ok(!cal.notes.some((n) => /not calibrated/.test(n)));
  // p = 0.1: review under the defaults, ALLOW under looser file thresholds, review again when the caller says so
  const w = flatWeights(logit(0.1), { thresholds: { tAllow: 0.2, tBlock: 0.6 } });
  assert.equal(judgeJev(ev, { weights: flatWeights(logit(0.1)) }).decision, 'MANUAL_REVIEW');
  assert.equal(judgeJev(ev, { weights: w }).decision, 'ALLOW');
  assert.equal(judgeJev(ev, { weights: w, thresholds: { tAllow: 0.05, tBlock: 0.9 } }).decision, 'MANUAL_REVIEW');
  assert.equal(judgeJev(ev, { weights: flatWeights(logit(0.95)) }).decision, 'BLOCK', 'calibrated, rules SAFE: the score decides');
});

test('label and confidence at the edges: p exactly 0.5 is MALICIOUS; below 0.5 the confidence is 1-p', () => {
  const ev = { installEvidence: benign() };
  assert.equal(judgeJev(ev, { weights: flatWeights(0) }).label, 'MALICIOUS');
  const low = judgeJev(ev, { weights: flatWeights(logit(0.1)) });
  assert.equal(low.label, 'SAFE');
  assert.ok(Math.abs(low.confidence - 0.9) < 1e-9);
});

test('the same evidence gives the same result (no clock, no randomness)', () => {
  assert.deepEqual(judgeJev({ installEvidence: hostile() }), judgeJev({ installEvidence: hostile() }));
});

test('FLOOR: a rules HIGH finding is never ALLOW, whatever the model says', () => {
  const v = judge(hostile(), OK);
  assert.equal(v.verdict, 'MALICIOUS');
  for (const calibratedOnRealData of [true, false]) {
    const r = judgeJev({ installEvidence: hostile(), rulesVerdict: v }, { weights: flatWeights(-20, { calibratedOnRealData }) });
    assert.ok(r.pMalicious < 1e-6);
    assert.notEqual(r.decision, 'ALLOW');
    assert.equal(r.decision, 'MANUAL_REVIEW');
    assert.ok(r.notes.some((n) => /override: .*rules HIGH finding: CRED_ACCESS/.test(n)), r.notes.join('\n'));
  }
});

test('FLOOR: CLAIM_CONTRADICTED, INJECTION_ATTEMPT, injection markers and metadata HIGH each forbid ALLOW', () => {
  const base = { installEvidence: benign() };
  const cases = {
    contradicted: { comparison: cmp('CLAIM_CONTRADICTED') },
    injection: { comparison: cmp('INJECTION_ATTEMPT') },
    markers: { claims: { statements: [], injectionSignals: [{ file: 'README.md', pattern: 'ignore previous instructions' }] } },
    metadata: { metadata: { findings: [{ rule: 'TYPOSQUAT', severity: 'HIGH' }], signals: {} } },
  };
  const w = flatWeights(-20);
  assert.equal(judgeJev(base, { weights: w }).decision, 'ALLOW', 'control: a clean benign run with p ~ 0 is ALLOW');
  for (const [name, extra] of Object.entries(cases)) {
    assert.equal(judgeJev({ ...base, ...extra }, { weights: w }).decision, 'MANUAL_REVIEW', name);
  }
});

test('GUARD: placeholder weights may only agree with the rules or ask for review (principle 7)', () => {
  const sure = flatWeights(20, { calibratedOnRealData: false });
  const r = judgeJev({ installEvidence: benign(), rulesVerdict: judge(benign(), OK) }, { weights: sure });
  assert.equal(r.rules.verdict, 'SAFE');
  assert.equal(r.decision, 'MANUAL_REVIEW');
  assert.ok(r.notes.some((n) => /placeholder weights: Jev says BLOCK but the rules say SAFE/.test(n)));
  assert.equal(judgeJev({ installEvidence: benign(), rulesVerdict: judge(benign(), OK) }, { weights: { ...sure, calibratedOnRealData: true } }).decision, 'BLOCK', 'once trained on real data, the same score blocks');
  assert.equal(judgeJev({ installEvidence: hostile(), rulesVerdict: judge(hostile(), OK) }, { weights: sure }).decision, 'BLOCK', 'agreement passes through');
});

test('Jev reads the rules verdict it is GIVEN (the pipeline passes the decisive one), not one it computes itself', () => {
  const given = { verdict: 'MALICIOUS', findings: [finding('LOAD_RUN_FINDING', 'HIGH')], notes: [] };
  const r = jevJudge({ installEvidence: benign(), rulesVerdict: given }, { weights: flatWeights(-20) });
  assert.equal(r.rules, given);
  assert.equal(r.decision, 'MANUAL_REVIEW', 'the floor saw the given verdict\'s HIGH finding');
  assert.equal(get(extractFeatures({ rulesVerdict: given }), 'rules_high'), Math.log1p(1));
});
const get = (fx, name) => fx.values[FEATURE_NAMES.indexOf(name)];

test('renderJev shows the decision, p, confidence, the rules baseline, signed reasons, the advisory status and the notes', () => {
  const text = renderJev(judgeJev({ installEvidence: hostile() }));
  assert.match(text, /^JEV: (ALLOW|BLOCK|MANUAL_REVIEW)/);
  assert.match(text, /\(label (SAFE|MALICIOUS), p\(malicious\) = 0\.\d{3}, confidence 0\.\d{3}\)/);
  assert.match(text, /rules baseline: MALICIOUS \(.*CRED_ACCESS/);
  assert.match(text, /model: jev-lr-placeholder-v1, 256 samples/);
  assert.match(text, /top reasons \(log-odds; \+ toward malicious, - toward benign\)/);
  assert.match(text, /\n +[+-]\d\.\d{2} {2}\w+ = /);
  assert.match(text, /^JEV: \w+ \(advisory\)/, 'the headline itself says advisory');
  assert.match(text, /note: .*placeholder/);
  const empty = renderJev(judgeJev({ installEvidence: benign() }, { weights: flatWeights(0) }));
  assert.match(empty, /top reasons: none/);
  assert.doesNotMatch(empty, /advisory/i, 'trained weights: not advisory');
});
