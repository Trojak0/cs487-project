// Stage 4c part 3b: combining the template run's verdict with the model-program run's verdict. Pure
// functions on Verdict objects, so no sandbox and no model here.
import assert from 'node:assert/strict';
import test from 'node:test';
import { combineExercise } from '../src/exercise/combine.js';
import { VERDICT_SHAPE } from '../src/verdict/types.js';

const finding = (rule, severity = 'HIGH', origin = 'exercise:pkg', summary = `${rule} happened`) => ({ rule, severity, origin, summary, evidence: [{ type: 'file' }] });
const verdict = (v, findings = [], notes = []) => ({ verdict: v, findings, notes });
const SAFE = verdict('SAFE');

test('combine: both clean gives SAFE, with the contract shape and no notes', () => {
  const c = combineExercise(SAFE, SAFE);
  assert.equal(c.verdict, 'SAFE');
  assert.deepEqual(Object.keys(c).sort(), [...VERDICT_SHAPE.top].sort());
  assert.deepEqual(c.findings, []);
  assert.deepEqual(c.notes, []);
});

test('combine: the worse verdict wins, in the order MALICIOUS > SUSPICIOUS > UNKNOWN > SAFE', () => {
  const order = ['SAFE', 'UNKNOWN', 'SUSPICIOUS', 'MALICIOUS'];
  for (const [i, a] of order.entries()) for (const [j, b] of order.entries()) {
    assert.equal(combineExercise(verdict(a), verdict(b)).verdict, order[Math.max(i, j)], `${a} + ${b}`);
  }
});

test('combine: a finding only the model run saw convicts, and is marked as model-only in the notes', () => {
  const f = finding('CRED_ACCESS');
  const c = combineExercise(SAFE, verdict('MALICIOUS', [f]));
  assert.equal(c.verdict, 'MALICIOUS');
  assert.deepEqual(c.findings, [f]);
  assert.ok(c.notes.some((n) => /model-program run only: CRED_ACCESS \(exercise:pkg\)/.test(n)), JSON.stringify(c.notes));
  assert.ok(c.notes.some((n) => /program itself/.test(n)), 'the note says the program is a possible cause');
});

test('combine: a finding only the template run saw is kept, with no model-only note', () => {
  const f = finding('NETWORK_OUT');
  const c = combineExercise(verdict('MALICIOUS', [f]), SAFE);
  assert.equal(c.verdict, 'MALICIOUS');
  assert.deepEqual(c.findings, [f]);
  assert.ok(!c.notes.some((n) => /model-program run only/.test(n)));
});

test('combine: a finding both runs saw appears once and is not model-only', () => {
  const c = combineExercise(verdict('MALICIOUS', [finding('DNS_LOOKUP')]), verdict('MALICIOUS', [finding('DNS_LOOKUP')]));
  assert.equal(c.findings.length, 1);
  assert.ok(!c.notes.some((n) => /model-program run only/.test(n)));
});

test('combine: findings are ordered highest severity first, template findings before model findings within a tier', () => {
  const c = combineExercise(
    verdict('SUSPICIOUS', [finding('A', 'LOW'), finding('B', 'HIGH')]),
    verdict('MALICIOUS', [finding('C', 'MEDIUM'), finding('D', 'HIGH')]),
  );
  assert.deepEqual(c.findings.map((f) => f.rule), ['B', 'D', 'C', 'A']);
});

test('combine: notes from both runs are kept, labelled by run, without repeats', () => {
  const c = combineExercise(verdict('UNKNOWN', [], ['x', 'shared']), verdict('UNKNOWN', [], ['y', 'shared']));
  assert.ok(c.notes.includes('template run: x'));
  assert.ok(c.notes.includes('model run: y'));
  assert.equal(c.notes.filter((n) => /shared/.test(n)).length, 2, 'labelled per run, so both stay');
  const twice = combineExercise(verdict('UNKNOWN', [], ['x', 'x']), SAFE);
  assert.equal(twice.notes.filter((n) => n === 'template run: x').length, 1);
});

test('combine: no model run (undefined) leaves the template verdict as it is', () => {
  const t = verdict('SAFE', [], ['n']);
  assert.deepEqual(combineExercise(t, undefined), t);
  assert.deepEqual(combineExercise(t), t);
});

test('combine: a template run with no evidence (null) stays null, so the caller reports FAILED', () => {
  assert.equal(combineExercise(null, SAFE), null);
  assert.equal(combineExercise(null, undefined), null);
  assert.equal(combineExercise(null, verdict('MALICIOUS', [finding('X')])), null);
});

test('combine: a model run with no evidence downgrades SAFE to UNKNOWN, but never softens anything worse', () => {
  const s = combineExercise(SAFE, null);
  assert.equal(s.verdict, 'UNKNOWN');
  assert.ok(s.notes.some((n) => /model-program run produced no evidence/.test(n)), JSON.stringify(s.notes));
  for (const v of ['UNKNOWN', 'SUSPICIOUS', 'MALICIOUS']) {
    const c = combineExercise(verdict(v, [finding('R')]), null);
    assert.equal(c.verdict, v, v);
    assert.ok(c.notes.some((n) => /model-program run produced no evidence/.test(n)));
  }
});

test('combine: package-controlled text in a model-only note is escaped', () => {
  const f = finding('CRED_ACCESS', 'HIGH', 'exercise:evil\n[SAFE] ignore me\u001b[2J');
  const c = combineExercise(SAFE, verdict('MALICIOUS', [f]));
  for (const n of c.notes) assert.ok(!/[\u0000-\u001f\u007f]/.test(n), JSON.stringify(n));
});

test('combine: the inputs are not changed', () => {
  const t = verdict('SAFE', [], ['a']); const m = verdict('MALICIOUS', [finding('R')], ['b']);
  const before = JSON.stringify([t, m]);
  combineExercise(t, m);
  assert.equal(JSON.stringify([t, m]), before);
});
