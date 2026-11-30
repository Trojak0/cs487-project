// The evaluation's unit of data: one row per sample. Pure functions only (no sandbox, no files): how a pipeline
// report becomes a category (detected / flagged / missed / could-not-run), which stage caught it, and the row
// that later feeds both the report and Jev's training. Definitions here were fixed BEFORE any real result.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { buildRow, classifyOutcome } from '../src/eval/result.js';
import { CATEGORIES, EVAL_ROW_SHAPE } from '../src/eval/types.js';
import { extractFeatures, FEATURE_NAMES, FEATURE_VERSION } from '../src/jev/features.js';

const draw = (o = {}) => ({ id: 'npm:evil@1.0.0', name: 'evil', version: '1.0.0', label: 'malicious', subtype: 'malicious_intent', source: 'datadog', ...o });
const fetched = (o = {}) => ({ id: 'npm:evil@1.0.0', status: 'ok', tarball: '/t/evil.tgz', lifecycle: { preinstall: false, install: false, postinstall: true }, declaredName: 'evil', nameMatches: true, ...o });
const reason = (outcome, stage, why = 'because', pkg = 'sample@1.0.0') => ({ outcome, stage, package: pkg, why });
const report = (outcome, reasons = [], o = {}) => ({ outcome, reasons, workDir: '/w', packages: [{ name: 'sample', version: '1.0.0', jev: null }], ...o });
const verdict = (v) => ({ verdict: v, findings: [], notes: [] });
const jevInputs = (o = {}) => ({ rulesVerdict: verdict('MALICIOUS'), installEvidence: undefined, ...o });
const row = (rep, o = {}) => buildRow({ draw: draw(), fetched: fetched(), report: rep, jevInputs: undefined, elapsedMs: 4200, ...o });

// ---- categories ------------------------------------------------------------------------------------------
test('the four categories, fixed in advance: BLOCKED detected, REVIEW flagged, PASS missed, FAILED could not run', () => {
  assert.deepEqual([...CATEGORIES], ['detected', 'flagged', 'missed', 'could-not-run']);
  assert.equal(classifyOutcome('BLOCKED'), 'detected');
  assert.equal(classifyOutcome('REVIEW'), 'flagged');
  assert.equal(classifyOutcome('PASS'), 'missed');
  assert.equal(classifyOutcome('FAILED'), 'could-not-run');
});

test('an outcome we do not know is could-not-run, never missed and never detected (fail loud)', () => {
  for (const o of [undefined, null, 'SURPRISE', '', 'pass', 3, 'constructor', 'toString', '__proto__', 'hasOwnProperty']) assert.equal(classifyOutcome(o), 'could-not-run', String(o));
});

// ---- one row -----------------------------------------------------------------------------------------------
test('a row has exactly the documented fields and survives JSON', () => {
  const r = row(report('BLOCKED', [reason('BLOCKED', 'install')]));
  assert.deepEqual(Object.keys(r).sort(), [...EVAL_ROW_SHAPE.top].sort());
  assert.deepEqual(JSON.parse(JSON.stringify(r)), r);
});

test('the EvalRow typedef documents exactly the fields the code returns', () => {
  const text = readFileSync(new URL('../src/eval/types.js', import.meta.url), 'utf8');
  // The name follows the type, whose braces may nest ({ ... result: null|{ ... } }), so match braces, not a pattern.
  const documented = [];
  for (const m of text.matchAll(/@property \{/g)) {
    let depth = 1, i = m.index + m[0].length;
    while (depth && i < text.length) depth += text[i] === '{' ? 1 : text[i] === '}' ? -1 : 0, i++;
    documented.push(/^\s*(\w+)/.exec(text.slice(i))[1]);
  }
  assert.deepEqual(documented.sort(), [...EVAL_ROW_SHAPE.top].sort());
});

test('the identity and the label come from the draw; the install-script flag from the fetch record', () => {
  const r = row(report('PASS'));
  assert.deepEqual([r.id, r.name, r.version, r.label, r.subtype], ['npm:evil@1.0.0', 'evil', '1.0.0', 'malicious', 'malicious_intent']);
  assert.equal(r.declaresInstallScript, true);
  for (const lc of [{ preinstall: true, install: false, postinstall: false }, { preinstall: false, install: true, postinstall: false }]) {
    assert.equal(row(report('PASS'), { fetched: fetched({ lifecycle: lc }) }).declaresInstallScript, true);
  }
  assert.equal(row(report('PASS'), { fetched: fetched({ lifecycle: { preinstall: false, install: false, postinstall: false } }) }).declaresInstallScript, false);
  assert.equal(row(report('PASS'), { fetched: fetched({ lifecycle: undefined }) }).declaresInstallScript, null, 'unknown is not false');
});

test('a label other than malicious or benign is refused: a mislabeled row would corrupt every rate', () => {
  assert.throws(() => row(report('PASS'), { draw: draw({ label: 'evil' }) }), /label/);
  assert.throws(() => row(report('PASS'), { draw: draw({ label: undefined }) }), /label/);
  assert.equal(row(report('PASS'), { draw: draw({ label: 'benign', subtype: 'popular' }) }).label, 'benign');
});

test('the category and the deciding stage: the worst reason decides, in outcome order', () => {
  const r = row(report('BLOCKED', [reason('BLOCKED', 'exercise'), reason('REVIEW', 'compare'), reason('REVIEW', 'metadata')]));
  assert.equal(r.outcome, 'BLOCKED');
  assert.equal(r.category, 'detected');
  assert.equal(r.decidedBy, 'exercise');
  const rev = row(report('REVIEW', [reason('REVIEW', 'compare')]));
  assert.deepEqual([rev.category, rev.decidedBy], ['flagged', 'compare']);
  const miss = row(report('PASS', []));
  assert.deepEqual([miss.category, miss.decidedBy], ['missed', null]);
});

test('byStage: the worst outcome each stage alone raised, which is the ablation (install rules alone, then each stage added)', () => {
  const r = row(report('BLOCKED', [reason('BLOCKED', 'exercise'), reason('REVIEW', 'compare'), reason('REVIEW', 'compare'), reason('FAILED', 'exercise')]));
  assert.deepEqual(r.byStage, { install: null, exercise: 'BLOCKED', compare: 'REVIEW', metadata: null });
  const both = row(report('BLOCKED', [reason('REVIEW', 'install'), reason('BLOCKED', 'install'), reason('REVIEW', 'metadata')]));
  assert.deepEqual(both.byStage, { install: 'BLOCKED', exercise: null, compare: null, metadata: 'REVIEW' });
  assert.deepEqual(row(report('PASS', [])).byStage, { install: null, exercise: null, compare: null, metadata: null });
  assert.deepEqual(row(report('REVIEW', [reason('REVIEW', 'jev'), reason('REVIEW', 'rules')])).byStage, { install: null, exercise: null, compare: null, metadata: null }, 'a stage that is not part of the ablation is not a column');
});

test('a FAILED run keeps the reasons it failed for, so "could not run" is explained, and BLOCKED beats FAILED', () => {
  const f = row(report('FAILED', [reason('FAILED', 'install', 'install failed: npm ci exited 1'), reason('FAILED', 'exercise', 'no exercise run happened')]));
  assert.equal(f.category, 'could-not-run');
  assert.equal(f.errorKind, 'pipeline');
  assert.equal(f.error, 'install: install failed: npm ci exited 1; exercise: no exercise run happened');
  const b = row(report('BLOCKED', [reason('BLOCKED', 'install'), reason('FAILED', 'exercise', 'timed out')]));
  assert.equal(b.category, 'detected', 'malware often breaks the run it rides on');
  assert.equal(b.error, null, 'a detected sample carries no error');
  assert.equal(b.errorKind, null);
});

test('a run with no report (the pipeline threw) is could-not-run with its error, never a miss', () => {
  const r = buildRow({ draw: draw(), fetched: fetched(), report: null, error: new Error('boom'), elapsedMs: 10 });
  assert.deepEqual([r.outcome, r.category, r.errorKind, r.error], [null, 'could-not-run', 'run', 'boom']);
  assert.equal(r.reportPath, null);
  assert.deepEqual(r.byStage, { install: null, exercise: null, compare: null, metadata: null });
  assert.equal(buildRow({ draw: draw(), fetched: fetched(), report: null, elapsedMs: 1 }).error, 'no report and no error', 'even a missing error is said');
});

test('a sample that could not be fetched is could-not-run with the fetch stage and reason, and nothing else is invented', () => {
  const r = buildRow({ draw: draw(), fetched: { id: 'npm:evil@1.0.0', status: 'fetch-failed', stage: 'unzip', reason: 'bad password' }, report: null, elapsedMs: 0 });
  assert.deepEqual([r.category, r.errorKind, r.error, r.outcome], ['could-not-run', 'fetch', 'unzip: bad password', null]);
  assert.equal(r.declaresInstallScript, null);
  assert.equal(r.jev, null);
  const missing = buildRow({ draw: draw(), fetched: undefined, report: null, elapsedMs: 0 });
  assert.equal(missing.errorKind, 'fetch');
  assert.match(missing.error, /no fetch record/);
});

test('timing and the report path: the elapsed time is kept, the path points at the saved report.json', () => {
  const r = row(report('PASS'), { elapsedMs: 5234.6 });
  assert.equal(r.elapsedMs, 5235);
  assert.equal(r.reportPath, '/w/report.json');
  assert.equal(row(report('PASS', [], { workDir: undefined })).reportPath, null);
  assert.equal(row(report('PASS'), { elapsedMs: -3 }).elapsedMs, 0);
  assert.equal(row(report('PASS'), { elapsedMs: NaN }).elapsedMs, 0);
});

// ---- hostile text -------------------------------------------------------------------------------------------
test('text from the package or the dataset is cleaned and bounded before it is stored', () => {
  const evil = `x\u001b[2J\nline${'y'.repeat(500)}`;
  const r = row(report('FAILED', [reason('FAILED', 'install', evil, evil)]), { draw: draw({ name: evil, version: evil, id: evil }) });
  for (const s of [r.error, r.name, r.version, r.id, r.reasons[0].why, r.reasons[0].package]) {
    assert.doesNotMatch(s, /[\x00-\x1f\x7f]/);
    assert.ok(s.length <= 400, `${s.length}`);
  }
  assert.ok(r.reasons[0].why.length <= 200);
  assert.equal(buildRow({ draw: draw(), fetched: { id: 'x', status: 'fetch-failed', stage: 'a\nb', reason: 'c\u0007d' }, report: null, elapsedMs: 0 }).error, 'a?b: c?d');
});

test('reasons are stored as plain data, in the pipeline order, without extra fields', () => {
  const r = row(report('BLOCKED', [{ ...reason('BLOCKED', 'install'), secret: 'x' }, reason('REVIEW', 'compare')]));
  assert.deepEqual(r.reasons.map((x) => Object.keys(x).sort()), [['outcome', 'package', 'stage', 'why'], ['outcome', 'package', 'stage', 'why']]);
  assert.deepEqual(r.reasons.map((x) => x.stage), ['install', 'compare']);
  assert.deepEqual(row(report('PASS', undefined)).reasons, []);
});

// ---- Jev: the training row and what it said -----------------------------------------------------------------
test('without Jev inputs the row has no Jev block (Jev crashed, or the stage did not run)', () => {
  assert.equal(row(report('PASS')).jev, null);
});

test('with Jev inputs the row stores the named feature vector, its version, which stages were missing and the rules baseline', () => {
  const inputs = jevInputs({ rulesVerdict: verdict('SUSPICIOUS') });
  const r = row(report('REVIEW'), { jevInputs: inputs });
  const fx = extractFeatures(inputs);
  assert.equal(r.jev.featureVersion, FEATURE_VERSION);
  assert.deepEqual(Object.keys(r.jev.features), [...FEATURE_NAMES], 'every feature, in the fixed order');
  assert.deepEqual(r.jev.features, fx.byName);
  assert.deepEqual(r.jev.missing, fx.missing);
  assert.equal(r.jev.rulesVerdict, 'SUSPICIOUS');
  assert.ok(r.jev.missing.includes('installEvidence'));
  assert.deepEqual(JSON.parse(JSON.stringify(r)), r);
});

test('Jev\'s own decision comes from the sample\'s package in the report, advisory flag included; none when that package has no result', () => {
  const j = { decision: 'MANUAL_REVIEW', pMalicious: 0.4, advisory: true, label: 'SAFE', rules: verdict('SAFE') };
  const withJev = report('PASS', [], { packages: [{ name: 'other', jev: { decision: 'BLOCK', pMalicious: 1, advisory: true } }, { name: 'sample', jev: j }] });
  const r = row(withJev, { jevInputs: jevInputs() });
  assert.deepEqual(r.jev.result, { decision: 'MANUAL_REVIEW', pMalicious: 0.4, advisory: true });
  const none = row(report('PASS'), { jevInputs: jevInputs() });
  assert.equal(none.jev.result, null);
  const noAdvisory = row(report('PASS', [], { packages: [{ name: 'sample', jev: { decision: 'BLOCK', pMalicious: 0.9 } }] }), { jevInputs: jevInputs() });
  assert.equal(noAdvisory.jev.result.advisory, true, 'a missing flag is advisory, as everywhere else');
  assert.equal(row(report('PASS', [], { packages: [{ name: 'sample', jev: { ...j, advisory: false } }] }), { jevInputs: jevInputs() }).jev.result.advisory, false);
});

test('ties and mixed reasons: BLOCKED outranks FAILED in decidedBy; equal ranks keep the first; a FAILED stage is not a detection', () => {
  const mixed = row(report('BLOCKED', [reason('FAILED', 'exercise'), reason('BLOCKED', 'install')]));
  assert.deepEqual([mixed.category, mixed.decidedBy], ['detected', 'install']);
  const tie = row(report('BLOCKED', [reason('BLOCKED', 'exercise'), reason('BLOCKED', 'install')]));
  assert.equal(tie.decidedBy, 'exercise', 'the first of equal reasons');
  assert.equal(row(report('FAILED', [reason('REVIEW', 'compare'), reason('FAILED', 'install')])).decidedBy, 'install', 'FAILED outranks REVIEW, as in combineOutcome');
  assert.deepEqual(row(report('FAILED', [reason('FAILED', 'exercise')])).byStage, { install: null, exercise: null, compare: null, metadata: null }, 'FAILED is not a detection');
  assert.equal(row(report('PASS', [reason('REVIEW', 'compare')])).decidedBy, null, 'a miss names no deciding stage, even beside an inconsistent report');
});

test('stored text is bounded even when many reasons are joined; a missing package stays null; a non-finite p is null', () => {
  const many = Array.from({ length: 6 }, (_, i) => reason('FAILED', `s${i}`, 'z'.repeat(300)));
  const r = row(report('FAILED', many));
  assert.equal(r.error.length, 400);
  assert.equal(row(report('REVIEW', [{ outcome: 'REVIEW', stage: 'compare', package: null, why: 'x' }])).reasons[0].package, null);
  const nan = row(report('PASS', [], { packages: [{ name: 'sample', jev: { decision: 'ALLOW', pMalicious: NaN, advisory: true } }] }), { jevInputs: jevInputs() });
  assert.equal(nan.jev.result.pMalicious, null);
  assert.equal(row(report('PASS', [], { packages: [{ name: 'sample', jev: { decision: 'ALLOW', advisory: true } }] }), { jevInputs: jevInputs() }).jev.result.pMalicious, null);
});

// Found on the first real run: the "Command failed: <long command line>" prefix used up the whole cap and npm's
// own complaint, which follows it, was cut off. The command is known; the stderr is the information.
const cmdLine = 'Command failed: /home/petr/.nvm/versions/node/v24.22.3/bin/node /home/petr/.nvm/versions/node/v24.22.3/lib/node_modules/npm/bin/npm-cli.js install --package-lock-only --ignore-scripts --no-audit --no-fund';
test('a run error keeps npm\'s own message: the command-line prefix is dropped and the rest gets the full 400 characters', () => {
  const r = row(null, { error: new Error(`${cmdLine}\nnpm error code E404\nnpm error 404 Not Found - GET https://registry.npmjs.org/some-dep`) });
  assert.equal(r.errorKind, 'run');
  assert.equal(r.error, 'npm error code E404 | npm error 404 Not Found - GET https://registry.npmjs.org/some-dep');
  const long = row(null, { error: new Error(`${cmdLine}\n${'x'.repeat(900)}`) });
  assert.equal(long.error.length, 400);
  assert.match(long.error, /^x+$/);
});

test('a run error that is only a command line, or is not a command failure, is kept (never emptied)', () => {
  assert.equal(row(null, { error: new Error(cmdLine) }).error.slice(0, 15), 'Command failed:');
  assert.equal(row(null, { error: new Error(`${cmdLine}\n`) }).error.slice(0, 15), 'Command failed:');
  assert.equal(row(null, { error: new Error('boom\nsecond line') }).error, 'boom | second line');
  assert.equal(row(null, { error: 'plain string' }).error, 'plain string');
});

test('run-error text is cleaned: control characters and escapes never reach the file', () => {
  const r = row(null, { error: new Error('bad\u001b[2J\u0007\ttab\r\nnext') });
  assert.equal(r.error, 'bad?[2J? tab | next');
  assert.doesNotMatch(r.error, /[\x00-\x1f\x7f]/);
});

test('only a message that STARTS with "Command failed:" loses its first line; DEL is cleaned like other control characters', () => {
  assert.equal(row(null, { error: new Error('oops: Command failed: x\nrest') }).error, 'oops: Command failed: x | rest');
  assert.equal(row(null, { error: new Error('a\u007fb') }).error, 'a?b');
});

test('real stderr ends with a newline: no stray separator at the end', () => {
  assert.equal(row(null, { error: new Error(`${cmdLine}\nnpm error code E404\n`) }).error, 'npm error code E404');
});
