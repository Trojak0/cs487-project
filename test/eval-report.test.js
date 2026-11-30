// The evaluation report: counts, the two honest headline lines per half, attribution (who was blamed), the
// could-not-run breakdown, and a markdown rendering that treats every package-controlled string as hostile.
import assert from 'node:assert/strict';
import test from 'node:test';
import { blamesSample, buildReport, parseReportArgs, renderReport, wilson } from '../src/eval/report.js';

const close = (a, b, msg) => assert.ok(Math.abs(a - b) < 0.0006, `${msg ?? ''} ${a} vs ${b}`);
const TOOL = { commit: 'a'.repeat(40), dirty: false };

// ---- builders ----------------------------------------------------------------------------------------------------
const R = (outcome, stage, pkg, why = 'because') => ({ outcome, stage, package: pkg, why });
const CAT = { BLOCKED: 'detected', REVIEW: 'flagged', PASS: 'missed', FAILED: 'could-not-run' };
function mal(id, outcome, reasons = [], o = {}) {
  const name = o.name ?? id.replace(/^npm:/, '').replace(/@[^@]*$/, '');
  return { id, name, version: '1.0.0', label: 'malicious', subtype: 'malicious_intent', declaresInstallScript: true, outcome, category: CAT[outcome] ?? 'could-not-run',
    decidedBy: null, byStage: { install: null, exercise: null, compare: null, metadata: null }, errorKind: null, error: null, reasons, jev: null, elapsedMs: 1, reportPath: null, ...o };
}
const ben = (id, outcome, reasons = [], o = {}) => mal(id, outcome, reasons, { label: 'benign', subtype: 'popular_no_script', declaresInstallScript: false, ...o });
const doc = (rows, o = {}) => ({ version: 2, arm: 'no-llm', featureVersion: 'f1', tool: TOOL, draw: { seed: 's', datasetCommit: 'c' }, startedAt: '2026-11-30T20:00:00.000Z', rows, ...o });

// A malicious half of 10: 2 own-detected, 2 own-flagged, 1 flagged via a dependency only, 2 missed, 3 could-not-run.
const malRows = () => [
  mal('npm:m1@1.0.0', 'BLOCKED', [R('BLOCKED', 'install', 'm1')]),
  mal('npm:m2@1.0.0', 'BLOCKED', [R('BLOCKED', 'exercise', 'sample@1.0.0')]),
  mal('npm:m3@1.0.0', 'REVIEW', [R('REVIEW', 'compare', 'sample@1.0.0')]),
  mal('npm:m4@1.0.0', 'REVIEW', [R('REVIEW', 'install', 'm4, depx')]),
  mal('npm:m5@1.0.0', 'REVIEW', [R('REVIEW', 'install', 'evil-dep')]),
  mal('npm:m6@1.0.0', 'PASS'),
  mal('npm:m7@1.0.0', 'PASS', [], { declaresInstallScript: false }),
  mal('npm:m8@1.0.0', 'FAILED', [R('REVIEW', 'install', 'm8'), R('FAILED', 'install', null, 'install failed: x')], { errorKind: 'pipeline', error: 'install: install failed: x' }),
  mal('npm:m9@1.0.0', 'FAILED', [R('REVIEW', 'install', 'other-dep'), R('FAILED', 'install', null, 'install failed: y')], { errorKind: 'pipeline', error: 'install: install failed: y' }),
  mal('npm:m10@1.0.0', 'FAILED', [], { errorKind: 'fetch', error: 'integrity: nope' }),
];
// A benign half of 8: 4 clean passes, 1 false REVIEW, 1 false BLOCKED, 2 false FAILED.
const benRows = () => [
  ben('npm:b1@1.0.0', 'PASS'), ben('npm:b2@1.0.0', 'PASS'), ben('npm:b3@1.0.0', 'PASS', [], { declaresInstallScript: true }), ben('npm:b4@1.0.0', 'PASS'),
  ben('npm:b5@1.0.0', 'REVIEW', [R('REVIEW', 'compare', 'sample@1.0.0', 'claims vs behavior: UNDECLARED_NETWORK')]),
  ben('npm:b6@1.0.0', 'BLOCKED', [R('BLOCKED', 'install', 'b6')]),
  ben('npm:b7@1.0.0', 'FAILED', [R('FAILED', 'install', null, 'install failed: z')], { errorKind: 'pipeline', error: 'install: install failed: z' }),
  ben('npm:b8@1.0.0', 'FAILED', [], { errorKind: 'run', error: 'boom' }),
];
const report = () => buildReport({ malicious: doc(malRows()), benign: doc(benRows()) });

// ---- the interval ------------------------------------------------------------------------------------------------
test('wilson: known values, always inside [0, 1], and no interval for n = 0', () => {
  const a = wilson(0, 30); close(a.low, 0); close(a.high, 0.1135); assert.ok(a.low >= 0 && !Object.is(a.low, -0));
  const b = wilson(15, 30); close(b.low, 0.3315); close(b.high, 0.6685);
  const c = wilson(30, 30); close(c.low, 0.8865); assert.ok(c.high <= 1);
  const d = wilson(12, 17); close(d.low, 0.4687); close(d.high, 0.8672);
  assert.equal(wilson(0, 0), null);
  assert.throws(() => wilson(5, 3), /k/);
  assert.throws(() => wilson(-1, 3), /k/);
});

// ---- who is blamed -----------------------------------------------------------------------------------------------
test('blamesSample: install names real packages (a list), every other stage names the alias sample@version', () => {
  const row = { name: '@mastra/docker' };
  assert.equal(blamesSample(R('REVIEW', 'install', '@mastra/docker, @mastra/core'), row), true);
  assert.equal(blamesSample(R('REVIEW', 'install', '@mastra/core'), row), false);
  assert.equal(blamesSample(R('REVIEW', 'install', 'lifecycle:unknown'), row), false, 'unidentified blame is not credited');
  assert.equal(blamesSample(R('BLOCKED', 'exercise', 'sample@0.1.1'), row), true);
  assert.equal(blamesSample(R('REVIEW', 'compare', 'sample@2.0.0'), row), true);
  assert.equal(blamesSample(R('REVIEW', 'metadata', 'sample@2.0.0'), row), true);
  assert.equal(blamesSample(R('REVIEW', 'compare', 'left-pad@1.0.0'), row), false);
  assert.equal(blamesSample(R('REVIEW', 'compare', 'sampleX@1.0.0'), row), false);
  assert.equal(blamesSample(R('REVIEW', 'compare', 'sample'), row), false, 'no version, not the alias form');
  assert.equal(blamesSample(R('FAILED', 'install', null), row), false);
  assert.equal(blamesSample({ outcome: 'REVIEW', stage: 'install', package: undefined }, row), false);
  assert.equal(blamesSample(R('REVIEW', 'install', 'sample'), { name: 'other' }), false, 'the alias is not a real name at install');
  assert.equal(blamesSample(R('REVIEW', 'install', 'evil-sample-dep'), { name: 'sample-dep' }), false, 'a longer name that contains ours is another package');
});

// ---- the malicious half ------------------------------------------------------------------------------------------
test('malicious: credit only where the sample is blamed; a dependency-only flag is its own, separate number', () => {
  const m = report().malicious;
  assert.equal(m.total, 10);
  assert.deepEqual(m.counts, { detected: 2, flagged: 3, missed: 2, couldNotRun: 3 });
  assert.deepEqual({ ...m.credit }, { detectedOwn: 2, flaggedOwn: 2, viaDependency: 1 });
  assert.deepEqual(m.viaDependency, [{ id: 'npm:m5@1.0.0', outcome: 'REVIEW', blamed: ['evil-dep'] }]);
});

test('malicious: a detection whose BLOCKED reason blames only a dependency is not credited as detected', () => {
  const rows = [mal('npm:x@1.0.0', 'BLOCKED', [R('BLOCKED', 'install', 'dep'), R('REVIEW', 'compare', 'sample@1.0.0')]), mal('npm:y@1.0.0', 'BLOCKED', [R('BLOCKED', 'install', 'dep')])];
  const m = buildReport({ malicious: doc(rows), benign: doc(benRows()) }).malicious;
  assert.deepEqual({ ...m.credit }, { detectedOwn: 0, flaggedOwn: 1, viaDependency: 1 }, 'x downgrades to flagged, y is via a dependency');
});

test('malicious headline: of what ran, and of all; could-not-run counted as not caught in the second; intervals attached', () => {
  const h = report().malicious.headline;
  assert.deepEqual([h.ofRan.caught, h.ofRan.n], [4, 7]);
  assert.deepEqual([h.ofAll.caught, h.ofAll.n], [4, 10]);
  close(h.ofRan.rate, 4 / 7); close(h.ofAll.rate, 0.4);
  close(h.ofRan.ci.low, wilson(4, 7).low); close(h.ofAll.ci.high, wilson(4, 10).high);
});

test('malicious: what was caught is listed, with the stages that blamed the sample and the strongest reason', () => {
  const c = report().malicious.caught;
  assert.deepEqual(c.map((x) => [x.id, x.outcome, x.stages]), [
    ['npm:m1@1.0.0', 'BLOCKED', ['install']], ['npm:m2@1.0.0', 'BLOCKED', ['exercise']], ['npm:m3@1.0.0', 'REVIEW', ['compare']], ['npm:m4@1.0.0', 'REVIEW', ['install']],
  ]);
  const both = buildReport({ malicious: doc([mal('npm:a@1.0.0', 'BLOCKED', [R('REVIEW', 'compare', 'sample@1.0.0', 'soft'), R('BLOCKED', 'install', 'a', 'hard')])]), benign: doc(benRows()) }).malicious.caught;
  assert.equal(both[0].why, 'hard');
  assert.deepEqual(both[0].stages, ['compare', 'install']);
});

test('a FAILED reason that names the sample is not a flag: it does not make a could-not-run row "own-flag"', () => {
  const rows = [mal('npm:f@1.0.0', 'FAILED', [R('FAILED', 'exercise', 'sample@1.0.0', 'no run'), R('FAILED', 'install', 'f', 'x')], { errorKind: 'pipeline', error: 'e' })];
  const m = buildReport({ malicious: doc(rows), benign: doc(benRows()) }).malicious;
  assert.equal(m.couldNotRun.rows[0].kind, 'nothing');
});

test('via a dependency: an install blame list is split into the package names', () => {
  const rows = [mal('npm:g@1.0.0', 'REVIEW', [R('REVIEW', 'install', 'dep1, dep2'), R('REVIEW', 'compare', 'dep3@1.0.0')])];
  const m = buildReport({ malicious: doc(rows), benign: doc(benRows()) }).malicious;
  assert.deepEqual(m.viaDependency[0].blamed, ['dep1', 'dep2', 'dep3@1.0.0']);
});

test('malicious: the could-not-run rows are broken down by what was already said about them', () => {
  const c = report().malicious.couldNotRun;
  assert.deepEqual(c.byKind, { ownFlag: 1, dependencyFlag: 1, nothing: 1 });
  assert.deepEqual(c.rows.map((r) => [r.id, r.kind, r.errorKind]), [
    ['npm:m8@1.0.0', 'own-flag', 'pipeline'], ['npm:m9@1.0.0', 'dependency-flag', 'pipeline'], ['npm:m10@1.0.0', 'nothing', 'fetch'],
  ]);
  assert.equal(c.rows[2].error, 'integrity: nope');
});

test('malicious: misses are listed with their stratum; strata and the stage ablation come from the rows', () => {
  const m = report().malicious;
  assert.deepEqual(m.missed, [{ id: 'npm:m6@1.0.0', declaresInstallScript: true }, { id: 'npm:m7@1.0.0', declaresInstallScript: false }]);
  assert.equal(m.summary.byLabel.malicious.byStratum['no-install-script'].total, 1);
  // own flags per stage: install m1, m4 (+ m8 was could-not-run, not counted); exercise m2; compare m3
  assert.deepEqual(m.byStage.install, { any: 2, only: 2 });
  assert.deepEqual(m.byStage.exercise, { any: 1, only: 1 });
  assert.deepEqual(m.byStage.compare, { any: 1, only: 1 });
  assert.deepEqual(m.byStage.metadata, { any: 0, only: 0 });
});

test('ablation: "only" means no other stage also blamed the sample', () => {
  const rows = [mal('npm:a@1.0.0', 'BLOCKED', [R('BLOCKED', 'install', 'a'), R('REVIEW', 'compare', 'sample@1.0.0')])];
  const m = buildReport({ malicious: doc(rows), benign: doc(benRows()) }).malicious;
  assert.deepEqual(m.byStage.install, { any: 1, only: 0 });
  assert.deepEqual(m.byStage.compare, { any: 1, only: 0 });
});

// ---- the benign half ---------------------------------------------------------------------------------------------
test('benign: a clean pass, a false REVIEW, a false BLOCKED, and a "false FAILED" are four different things', () => {
  const b = report().benign;
  assert.equal(b.total, 8);
  assert.deepEqual({ ...b.counts }, { cleanPass: 4, falseReview: 1, falseBlocked: 1, falseFailed: 2 });
  assert.deepEqual(b.falsePositives.map((f) => [f.id, f.outcome]), [['npm:b5@1.0.0', 'REVIEW'], ['npm:b6@1.0.0', 'BLOCKED']]);
  assert.equal(b.falsePositives[0].reasons[0].why, 'claims vs behavior: UNDECLARED_NETWORK');
  assert.deepEqual(b.falseFailed.map((f) => [f.id, f.errorKind]), [['npm:b7@1.0.0', 'pipeline'], ['npm:b8@1.0.0', 'run']]);
});

test('benign: any flag is a false positive whoever is blamed', () => {
  const rows = [ben('npm:c@1.0.0', 'REVIEW', [R('REVIEW', 'install', 'some-dep')]), ben('npm:d@1.0.0', 'PASS')];
  const b = buildReport({ malicious: doc(malRows()), benign: doc(rows) }).benign;
  assert.equal(b.counts.falseReview, 1);
});

test('benign headline: flagged of what ran, and not-a-clean-pass of all', () => {
  const h = report().benign.headline;
  assert.deepEqual([h.flaggedOfRan.flagged, h.flaggedOfRan.n], [2, 6]);
  assert.deepEqual([h.notCleanOfAll.notClean, h.notCleanOfAll.n], [4, 8]);
  close(h.flaggedOfRan.ci.high, wilson(2, 6).high);
});

// ---- refusals ----------------------------------------------------------------------------------------------------
test('halves from different tool commits, arms or feature versions are not combined', () => {
  const m = doc(malRows());
  assert.throws(() => buildReport({ malicious: m, benign: doc(benRows(), { tool: { commit: 'b'.repeat(40), dirty: false } }) }), /tool/);
  assert.throws(() => buildReport({ malicious: m, benign: doc(benRows(), { arm: 'llm' }) }), /arm/);
  assert.throws(() => buildReport({ malicious: m, benign: doc(benRows(), { featureVersion: 'f2' }) }), /featureVersion/);
});

test('a dirty tool tree is allowed but warned about, for each half', () => {
  const dirty = { commit: TOOL.commit, dirty: true };
  const p = buildReport({ malicious: doc(malRows(), { tool: dirty }), benign: doc(benRows()) }).provenance;
  assert.equal(p.warnings.length, 1);
  assert.match(p.warnings[0], /malicious/);
  assert.match(p.warnings[0], /uncommitted/);
  assert.deepEqual(report().provenance.warnings, []);
});

test('a missing dirty flag is treated as dirty: only a literal false is clean', () => {
  const p = buildReport({ malicious: doc(malRows(), { tool: { commit: TOOL.commit } }), benign: doc(benRows()) }).provenance;
  assert.equal(p.warnings.length, 1);
});

test('a warning reaches the markdown', () => {
  const md = renderReport(buildReport({ malicious: doc(malRows(), { tool: { commit: TOOL.commit, dirty: true } }), benign: doc(benRows()) }));
  assert.match(md, /Warning: .*malicious half.*uncommitted/);
  assert.ok(!/Warning/.test(renderReport(report())));
});

test('a file that is not a results.json, is empty, or is in the wrong slot is refused', () => {
  const ok = doc(benRows());
  assert.throws(() => buildReport({ malicious: null, benign: ok }), /malicious/);
  assert.throws(() => buildReport({ malicious: { ...doc(malRows()), version: 1 }, benign: ok }), /version/);
  assert.throws(() => buildReport({ malicious: doc([]), benign: ok }), /no rows/);
  assert.throws(() => buildReport({ malicious: doc(benRows()), benign: ok }), /malicious/, 'benign rows in the malicious slot');
  assert.throws(() => buildReport({ malicious: doc(malRows()), benign: doc(malRows()) }), /benign/);
  assert.throws(() => buildReport({ malicious: doc(malRows()), benign: { ...ok, rows: 'x' } }), /not a list/);
  assert.throws(() => buildReport({ malicious: { ...doc(malRows()), tool: undefined }, benign: ok }), /tool commit/);
  assert.throws(() => buildReport({ malicious: doc(malRows()), benign: { ...ok, tool: { dirty: false } } }), /tool commit/);
});

test('provenance records what made each half', () => {
  const p = report().provenance;
  assert.equal(p.arm, 'no-llm');
  assert.equal(p.featureVersion, 'f1');
  assert.equal(p.tool.commit, TOOL.commit);
  assert.equal(p.malicious.draw.seed, 's');
  assert.equal(p.benign.startedAt, '2026-11-30T20:00:00.000Z');
});

// ---- the markdown ------------------------------------------------------------------------------------------------
test('the markdown says the headline numbers, both lines, and what could not run', () => {
  const md = renderReport(report());
  assert.match(md, /4 of 7/);
  assert.match(md, /4 of all 10/);
  assert.match(md, /flagged via a dependency/);
  assert.match(md, /npm:m5@1\.0\.0/);
  assert.match(md, /false FAILED/);
  assert.match(md, /npm:b6@1\.0\.0/);
  assert.match(md, /95% CI/);
  assert.match(md, /no-llm/);
  assert.match(md, new RegExp(TOOL.commit.slice(0, 10)));
  assert.match(md, /could-not-run is neither detected nor missed/);
  assert.match(md, /lower bound/);
});

test('the markdown never carries raw escape characters, HTML, or table-breaking text from a package', () => {
  const evil = (id) => mal(id, 'REVIEW', [R('REVIEW', 'install', 'x', 'why <script>alert(1)</script> | `tick` \u001b[2J\nnewline')], { name: 'x' });
  const render = (id) => renderReport(buildReport({ malicious: doc([...malRows(), evil(id)]), benign: doc(benRows()) }));
  const hostile = render('npm:zzz|b`c<script>@1.0.0');
  assert.ok(!hostile.includes('\u001b'));
  assert.ok(!hostile.includes('<script'));
  const plain = render('npm:zzzabcdef@1.0.0');
  const pipes = (md, needle) => md.split('\n').filter((l) => l.includes(needle)).map((l) => (l.match(/\|/g) ?? []).length);
  const a = pipes(hostile, 'zzz');
  assert.ok(a.length > 0, 'the hostile id is shown (escaped), so the comparison means something');
  assert.deepEqual(a, pipes(plain, 'zzz'), 'the same number of table cells');
});

// ---- command line ------------------------------------------------------------------------------------------------
test('arguments: both result directories are required, --out has a default, anything else is an error', () => {
  assert.deepEqual(parseReportArgs(['--malicious=/m', '--benign=/b']), { malicious: '/m', benign: '/b', out: 'docs/eval-report.md' });
  assert.deepEqual(parseReportArgs(['--malicious=/m', '--benign=/b', '--out=/tmp/r.md']), { malicious: '/m', benign: '/b', out: '/tmp/r.md' });
  assert.throws(() => parseReportArgs(['--benign=/b']), /--malicious/);
  assert.throws(() => parseReportArgs(['--malicious=/m']), /--benign/);
  assert.throws(() => parseReportArgs(['--malicious=/m', '--benign=/b', '--x']), /unknown option --x/);
  assert.throws(() => parseReportArgs(['--malicious=/m', '--benign=/b', '--out=']), /--out/);
});
