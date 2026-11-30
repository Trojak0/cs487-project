// The Jev training table: exportTable turns the two results.json files into the small committed file
// (datasets/jev-rows.json), loadTable reads it back and refuses anything that could silently shift a column.
import assert from 'node:assert/strict';
import test from 'node:test';
import { FEATURE_NAMES, FEATURE_VERSION } from '../src/jev/features.js';
import { TABLE_VERSION, exportTable, loadTable } from '../src/jev/dataset.js';

const TOOL = { commit: 'a'.repeat(40), dirty: false };
const zeros = () => Object.fromEntries(FEATURE_NAMES.map((n) => [n, 0]));
const R = (outcome, stage, pkg, why = 'because') => ({ outcome, stage, package: pkg, why });
const CAT = { BLOCKED: 'detected', REVIEW: 'flagged', PASS: 'missed', FAILED: 'could-not-run' };

function row(label, id, outcome, o = {}) {
  const name = id.replace(/^npm:/, '').replace(/@[^@]*$/, '');
  return {
    id, name, version: '1.0.0', label, subtype: 'x', declaresInstallScript: true, outcome, category: CAT[outcome],
    decidedBy: null, byStage: { install: null, exercise: null, compare: null, metadata: null }, errorKind: null, error: null,
    reasons: [], elapsedMs: 1, reportPath: null,
    jev: { featureVersion: FEATURE_VERSION, features: zeros(), missing: [], rulesVerdict: 'SAFE', result: { decision: 'MANUAL_REVIEW', pMalicious: 0.4, advisory: true } },
    ...o,
  };
}
const mal = (id, outcome, o) => row('malicious', id, outcome, o);
const ben = (id, outcome, o) => row('benign', id, outcome, o);
const doc = (rows, o = {}) => ({ version: 2, arm: 'no-llm', featureVersion: FEATURE_VERSION, tool: TOOL, draw: { seed: 's', datasetCommit: 'c' }, startedAt: 'x', rows, ...o });

const malDoc = () => doc([
  mal('npm:m1@1.0.0', 'BLOCKED', { reasons: [R('BLOCKED', 'install', 'm1')] }),
  mal('npm:m2@1.0.0', 'PASS'),
  mal('npm:m3@1.0.0', 'REVIEW', { reasons: [R('REVIEW', 'install', 'some-dependency')] }),
  mal('npm:m4@1.0.0', 'FAILED', { jev: null, errorKind: 'pipeline', error: 'install: failed' }),
]);
const benDoc = () => doc([
  ben('npm:b1@1.0.0', 'PASS'),
  ben('npm:@scope/b2@2.0.0', 'REVIEW', { reasons: [R('REVIEW', 'exercise', 'sample@2.0.0')] }),
  ben('npm:b3@1.0.0', 'FAILED', { jev: null, errorKind: 'pipeline', error: 'x' }),
]);
const build = (m = malDoc(), b = benDoc()) => exportTable({ malicious: m, benign: b });

// ---- exportTable: what goes in --------------------------------------------------------------------------------------
test('export: keeps the rows that ran, sorted by id, and lists the rest as excluded', () => {
  const t = build();
  assert.equal(t.version, TABLE_VERSION);
  assert.equal(t.featureVersion, FEATURE_VERSION);
  assert.deepEqual(t.rows.map((r) => r.id), ['npm:@scope/b2@2.0.0', 'npm:b1@1.0.0', 'npm:m1@1.0.0', 'npm:m2@1.0.0', 'npm:m3@1.0.0']);
  assert.deepEqual(t.excluded.map((r) => r.id), ['npm:b3@1.0.0', 'npm:m4@1.0.0']);
  assert.deepEqual(Object.keys(t.excluded[0]).sort(), ['category', 'id', 'label', 'why']);
});

test('export: a could-not-run row is excluded even if it carries a feature vector (a partial run is not behavior)', () => {
  const m = malDoc();
  m.rows.push(mal('npm:m5@1.0.0', 'FAILED', { errorKind: 'pipeline', error: 'exercise: crashed' })); // keeps the default jev block
  const t = build(m);
  assert.ok(!t.rows.some((r) => r.id === 'npm:m5@1.0.0'));
  assert.deepEqual(t.excluded.find((r) => r.id === 'npm:m5@1.0.0'), { id: 'npm:m5@1.0.0', label: 'malicious', category: 'could-not-run', why: 'could not run: there is no behavior to learn from' });
});

test('export: a row carries exactly these fields and nothing else', () => {
  const r = build().rows.find((x) => x.id === 'npm:m1@1.0.0');
  assert.deepEqual(Object.keys(r).sort(), ['blamed', 'category', 'features', 'id', 'label', 'missing', 'outcome', 'placeholder', 'rulesVerdict']);
  assert.equal(r.label, 'malicious');
  assert.equal(r.outcome, 'BLOCKED');
  assert.equal(r.rulesVerdict, 'SAFE');
  assert.deepEqual(r.placeholder, { decision: 'MANUAL_REVIEW', pMalicious: 0.4, advisory: true });
  assert.deepEqual(Object.keys(r.features), [...FEATURE_NAMES]);
});

test('export: blamed follows the eval counting rule (the sample itself, never a dependency)', () => {
  const by = Object.fromEntries(build().rows.map((r) => [r.id, r.blamed]));
  assert.equal(by['npm:m1@1.0.0'], true);            // install stage names the real package
  assert.equal(by['npm:@scope/b2@2.0.0'], true);     // other stages name the alias sample@<version>
  assert.equal(by['npm:m3@1.0.0'], false);           // flagged only through a dependency
  assert.equal(by['npm:m2@1.0.0'], false);           // PASS
  assert.equal(by['npm:b1@1.0.0'], false);
});

test('export: no package-controlled text reaches the table', () => {
  const m = malDoc();
  m.rows[0].reasons.push(R('REVIEW', 'install', 'HOSTILE-PKG-9', 'HOSTILE-WHY-9 <script>'));
  m.rows[3].error = 'HOSTILE-ERR-9';
  m.rows[0].name = 'HOSTILE-NAME-9';
  m.rows[0].subtype = 'HOSTILE-SUB-9';
  const text = JSON.stringify(build(m));
  assert.ok(text.includes('npm:m1@1.0.0'), 'the row itself is still there');
  for (const s of ['HOSTILE-PKG-9', 'HOSTILE-WHY-9', 'HOSTILE-ERR-9', 'HOSTILE-NAME-9', 'HOSTILE-SUB-9', '<script>']) assert.ok(!text.includes(s), s);
});

test('export: records where each half came from, and warns (not fails) when the two halves used different tool commits', () => {
  const t = build();
  assert.deepEqual(t.sources.malicious, { arm: 'no-llm', toolCommit: 'a'.repeat(40), seed: 's', datasetCommit: 'c' });
  assert.deepEqual(t.warnings, []);
  const b = benDoc(); b.tool = { commit: 'b'.repeat(40), dirty: false };
  const w = build(malDoc(), b).warnings;
  assert.equal(w.length, 1);
  assert.match(w[0], /different (versions|commits) of the tool/);
});

// ---- exportTable: what it refuses -----------------------------------------------------------------------------------
const refuses = (m, b, re) => assert.throws(() => build(m, b), re);

test('export refuses the model arm (its rows duplicate the no-LLM rows and would count twice)', () => {
  refuses(malDoc(), doc(benDoc().rows, { arm: 'llm' }), /arm/);
});
test('export refuses results made by an uncommitted tool', () => {
  refuses(doc(malDoc().rows, { tool: { commit: 'a'.repeat(40), dirty: true } }), benDoc(), /uncommitted|dirty/);
});
test('export refuses a results.json of another version or feature set', () => {
  refuses(doc(malDoc().rows, { version: 1 }), benDoc(), /version/);
  refuses(malDoc(), doc(benDoc().rows, { featureVersion: 'jev-features-v0' }), /feature set|featureVersion/);
});
test('export refuses a row filed in the wrong half', () => {
  const m = malDoc(); m.rows.push(ben('npm:wrong@1.0.0', 'PASS'));
  refuses(m, benDoc(), /npm:wrong@1\.0\.0.*(label|half)/);
});
test('export refuses a repeated id, inside a half or across halves', () => {
  const m = malDoc(); m.rows.push(mal('npm:m1@1.0.0', 'PASS'));
  refuses(m, benDoc(), /npm:m1@1\.0\.0.*(repeated|duplicate)/);
  const b = benDoc(); b.rows.push(ben('npm:m2@1.0.0', 'PASS'));
  refuses(malDoc(), b, /npm:m2@1\.0\.0.*(repeated|duplicate)/);
});
test('export refuses an id that is not a plain npm name@version', () => {
  const m = malDoc(); m.rows[0].id = 'npm:evil\nrow@1.0.0';
  refuses(m, benDoc(), /id/);
});
test('export accepts an old-style package name with capitals and rejects control characters in an id', () => {
  const b = benDoc(); b.rows.push(ben('npm:JSONStream@1.3.5', 'PASS'));
  assert.ok(build(malDoc(), b).rows.some((r) => r.id === 'npm:JSONStream@1.3.5'));
  for (const bad of ['npm:a b@1.0.0', 'npm:a\u202eb@1.0.0', 'npm:a@1.0.0\n', 'a@1.0.0', 'npm:../x@1.0.0']) {
    const m = malDoc(); m.rows[0].id = bad;
    assert.throws(() => build(m, benDoc()), /id/, JSON.stringify(bad));
  }
});
test('export names the row when its feature names do not match the feature set', () => {
  const m = malDoc(); delete m.rows[0].jev.features[FEATURE_NAMES[0]];
  refuses(m, benDoc(), /npm:m1@1\.0\.0.*feature names/);
  const m2 = malDoc(); m2.rows[0].jev.features.surprise = 1;
  refuses(m2, benDoc(), /npm:m1@1\.0\.0.*feature names/);
});
test('export refuses a feature value that is not a finite number', () => {
  const m = malDoc(); m.rows[0].jev.features[FEATURE_NAMES[3]] = null;
  refuses(m, benDoc(), /npm:m1@1\.0\.0.*finite/);
});
test('export refuses a row whose own feature set differs from the file’s', () => {
  const m = malDoc(); m.rows[0].jev.featureVersion = 'jev-features-v0';
  refuses(m, benDoc(), /npm:m1@1\.0\.0.*feature set/);
});
test('export refuses an unknown outcome, rules verdict or placeholder decision', () => {
  const m = malDoc(); m.rows[0].outcome = 'MAYBE';
  refuses(m, benDoc(), /npm:m1@1\.0\.0.*outcome/);
  const m2 = malDoc(); m2.rows[0].jev.result.decision = 'SHRUG';
  refuses(m2, benDoc(), /npm:m1@1\.0\.0.*decision/);
});

// ---- loadTable ------------------------------------------------------------------------------------------------------
const roundtrip = () => JSON.parse(JSON.stringify(build()));

test('load: gives each row its label as 0/1 and its features as a vector in FEATURE_NAMES order', () => {
  const t = roundtrip();
  t.rows.find((r) => r.id === 'npm:m1@1.0.0').features[FEATURE_NAMES[5]] = 2.5;
  const d = loadTable(t);
  assert.deepEqual(d.featureNames, [...FEATURE_NAMES]);
  const m1 = d.rows.find((r) => r.id === 'npm:m1@1.0.0');
  assert.equal(m1.y, 1);
  assert.equal(m1.x.length, FEATURE_NAMES.length);
  assert.equal(m1.x[5], 2.5);
  assert.equal(d.rows.find((r) => r.id === 'npm:b1@1.0.0').y, 0);
  assert.deepEqual(d.counts, { malicious: 3, benign: 2, excluded: 2 });
  assert.equal(d.excluded.length, 2);
});

test('load refuses anything that could shift a column or hide a row', () => {
  const bad = (mutate, re) => { const t = roundtrip(); mutate(t); assert.throws(() => loadTable(t), re); };
  bad((t) => { t.version = 99; }, /version/);
  bad((t) => { t.featureVersion = 'jev-features-v0'; }, /feature set|featureVersion/);
  bad((t) => { t.rows = null; }, /rows/);
  bad((t) => { delete t.rows[0].features[FEATURE_NAMES[0]]; }, /feature names/);
  bad((t) => { t.rows[0].features[FEATURE_NAMES[0]] = null; }, /finite/);
  bad((t) => { t.rows[0].label = 'suspicious'; }, /label/);
  bad((t) => { t.rows[1].id = t.rows[0].id; }, /(repeated|duplicate)/);
  bad((t) => { t.rows[0].category = 'could-not-run'; }, /could-not-run|ran/);
  bad((t) => { t.rows[0].id = 'npm:x\ny@1'; }, /id/);
});
