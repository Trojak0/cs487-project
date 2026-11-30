// The end-of-run summary: counts only. Rates, confusion matrix and the miss list are the report's job (a later
// piece); this is what you read at the terminal to see whether the run is worth believing.
import assert from 'node:assert/strict';
import test from 'node:test';
import { printable } from '../src/cli/render.js';
import { renderSummary, summarizeRows } from '../src/eval/summary.js';

const row = (id, category, o = {}) => ({ id, label: 'malicious', category, declaresInstallScript: true, errorKind: null, error: null, ...o });
const rows = [
  row('a', 'detected'), row('b', 'detected', { declaresInstallScript: false }), row('c', 'flagged'),
  row('d', 'missed', { declaresInstallScript: false }), row('e', 'missed', { declaresInstallScript: null }),
  row('f', 'could-not-run', { declaresInstallScript: null, errorKind: 'fetch', error: 'x: y' }),
  row('g', 'missed', { label: 'benign', declaresInstallScript: false }), row('h', 'detected', { label: 'benign' }),
];
const zero = { detected: 0, flagged: 0, missed: 0, 'could-not-run': 0 };

test('counts per label, per category; every category is always present, even at zero', () => {
  const s = summarizeRows(rows);
  assert.equal(s.total, 8);
  assert.deepEqual(s.byLabel.malicious.counts, { detected: 2, flagged: 1, missed: 2, 'could-not-run': 1 });
  assert.deepEqual(s.byLabel.benign.counts, { ...zero, detected: 1, missed: 1 });
  assert.deepEqual([s.byLabel.malicious.total, s.byLabel.benign.total], [6, 2]);
  assert.deepEqual(summarizeRows([]), { total: 0, byLabel: {}, missed: [], couldNotRun: [] });
});

test('split by whether the package declares an install script: yes, no, and unknown are three separate groups', () => {
  const m = summarizeRows(rows).byLabel.malicious.byStratum;
  assert.deepEqual(m['declares-install-script'], { total: 2, counts: { ...zero, detected: 1, flagged: 1 } });
  assert.deepEqual(m['no-install-script'], { total: 2, counts: { ...zero, detected: 1, missed: 1 } });
  assert.deepEqual(m.unknown, { total: 2, counts: { ...zero, missed: 1, 'could-not-run': 1 } });
});

test('the lists name the misses and the could-not-runs, with why; only malicious misses are the miss list', () => {
  const s = summarizeRows(rows);
  assert.deepEqual(s.missed, ['d', 'e']);
  assert.deepEqual(s.couldNotRun, [{ id: 'f', errorKind: 'fetch', error: 'x: y' }]);
});

test('a category we do not know is counted as could-not-run, never dropped and never a miss', () => {
  const s = summarizeRows([row('z', 'weird'), row('y', 'constructor')]);
  assert.equal(s.byLabel.malicious.counts['could-not-run'], 2);
  assert.equal(s.byLabel.malicious.counts.missed, 0);
  assert.equal(s.total, 2);
});

test('rendered: counts, the strata, the miss names, and the plain statement that could-not-run is neither detected nor missed', () => {
  const t = renderSummary(summarizeRows(rows)).join('\n');
  assert.match(t, /malicious +6 +detected 2 +flagged 1 +missed 2 +could-not-run 1/);
  assert.match(t, /benign +2 +detected 1 +flagged 0 +missed 1 +could-not-run 0/);
  assert.match(t, /declares an install script +2 +detected 1 +flagged 1 +missed 0 +could-not-run 0/);
  assert.match(t, /no install script +2 +detected 1 +flagged 0 +missed 1/);
  assert.match(t, /unknown +2/);
  assert.match(t, /missed \(malicious\): d, e/);
  assert.match(t, /could not run: f \(fetch: x: y\)/);
  assert.match(t, /could-not-run is neither detected nor missed/);
});

test('rendered: nothing to list means no list lines; an empty run says so', () => {
  const t = renderSummary(summarizeRows([row('a', 'detected')])).join('\n');
  assert.doesNotMatch(t, /missed \(malicious\):|could not run:/);
  assert.match(renderSummary(summarizeRows([])).join('\n'), /no samples/);
});

test('rendered text is printable ASCII even when an id or error is not', () => {
  const s = summarizeRows([row('e\u001b[2J', 'could-not-run', { errorKind: 'run', error: 'bad\u0007' }), row('m\u001b', 'missed')]);
  for (const l of renderSummary(s)) assert.equal(l, printable(l));
  assert.match(renderSummary(s).join('\n'), /e\\x1b\[2J/);
});

test('an unknown category also appears in the could-not-run list, and missing error fields come out as null', () => {
  const s = summarizeRows([{ id: 'z', label: 'malicious', category: 'weird', declaresInstallScript: true }]);
  assert.deepEqual(s.couldNotRun, [{ id: 'z', errorKind: null, error: null }]);
  assert.match(renderSummary(s).join('\n'), /could not run: z \(\?\)/);
});

test('rendering is deterministic: labels in alphabetical order whatever order the rows came in; empty strata are not printed', () => {
  const t = renderSummary(summarizeRows([row('m', 'detected'), row('b', 'missed', { label: 'benign' })])).join('\n');
  assert.ok(t.indexOf('benign') < t.indexOf('malicious'));
  assert.doesNotMatch(t, /unknown|no install script/);
});
