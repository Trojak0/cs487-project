// Stage 7, commit 5: which exercise program reached a behavior. Both exercise runs label their evidence
// 'exercise:<pkg>', so the label comes from the caller: a list entry can be { evidence, program }.
// 'model' means ONLY the model-written program reached it (the token-gated kind of behavior stage 4 exists to find).
// Run with: npm test
import assert from 'node:assert/strict';
import test from 'node:test';
import { compareClaims, extractBehaviors } from '../src/compare/compare.js';
import { BEHAVIOR_SHAPE } from '../src/compare/types.js';
import { T, claimsOf, exerciseEvidence, installEvidence, line, stmt } from './helpers/compare-evidence.js';

const tpl = (lines) => ({ evidence: exerciseEvidence(lines), program: 'template' });
const mdl = (lines) => ({ evidence: exerciseEvidence(lines), program: 'model' });
const viaOf = (c) => Object.fromEntries(c.unexplained.map((b) => [b.summary, b.via]));

test('plain Evidence has no via at all (callers that do not say which program ran are unaffected)', () => {
  const c = compareClaims(claimsOf([]), [exerciseEvidence([T.tcp('192.0.2.1', 443)])]);
  assert.equal(c.unexplained.length, 1);
  assert.ok(!('via' in c.unexplained[0]));
});

test('a behavior only the template program reached is via template, one only the model program reached is via model', () => {
  const c = compareClaims(claimsOf([]), [tpl([T.tcp('192.0.2.1', 443)]), mdl([T.tcp('192.0.2.2', 8443)])]);
  assert.deepEqual(viaOf(c), { 'connect 192.0.2.1:443/tcp': 'template', 'connect 192.0.2.2:8443/tcp': 'model' });
});

test('the same behavior in both runs counts ONCE and is via both', () => {
  const c = compareClaims(claimsOf([]), [tpl([T.tcp('192.0.2.1', 443)]), mdl([T.tcp('192.0.2.1', 443)])]);
  assert.deepEqual(viaOf(c), { 'connect 192.0.2.1:443/tcp': 'both' });
  assert.equal(c.findings.length, 1);
  assert.equal(c.findings[0].evidence.length, 1, 'the finding cites the behavior once');
});

test('a repeat count differing between runs does not make one behavior look like two (nor model-only)', () => {
  const once = [T.read('/etc/passwd')];
  const thrice = [T.read('/etc/passwd'), T.read('/etc/passwd'), T.read('/etc/passwd')];
  const c = compareClaims(claimsOf([]), [tpl(once), mdl(thrice)]);
  assert.equal(c.unexplained.length, 1);
  assert.equal(c.unexplained[0].via, 'both');
});

test('behavior that differs in what it did (a blocked read vs a successful one) is not merged', () => {
  const c = compareClaims(claimsOf([]), [tpl([T.read('/etc/passwd', false)]), mdl([T.read('/etc/passwd')])]);
  assert.deepEqual(c.unexplained.map((b) => b.via).sort(), ['model', 'template']);
});

test('dedupe never merges across runs: an install behavior and an exercise behavior stay separate', () => {
  const c = compareClaims(claimsOf([]), [installEvidence([T.tcp('192.0.2.1', 443)]), tpl([T.tcp('192.0.2.1', 443)])]);
  assert.deepEqual(c.unexplained.map((b) => b.run).sort(), ['exercise', 'install']);
});

test('an install behavior carries no via, and a program label on install Evidence is ignored with a note', () => {
  const c = compareClaims(claimsOf([]), [{ evidence: installEvidence([T.tcp('192.0.2.1', 443)]), program: 'model' }]);
  assert.ok(!('via' in c.unexplained[0]));
  assert.ok(c.notes.some((n) => /program label .* install/.test(n)));
});

test('an unknown program label is ignored with a note (never a crash, never a made-up via)', () => {
  const ev = exerciseEvidence([T.tcp('192.0.2.1', 443)]);
  const c = compareClaims(claimsOf([]), [{ evidence: ev, program: 'constructor' }, { evidence: ev, program: 42 }]);
  assert.ok(c.unexplained.every((b) => !('via' in b)));
  assert.equal(c.notes.filter((n) => /program label/.test(n)).length, 2);
});

test('a model-only behavior is named as such in the finding, and the evidence ref carries via', () => {
  const c = compareClaims(claimsOf([stmt('network', 'does-not', 'runtime', 'never touches the network')]), [tpl([]), mdl([T.tcp('192.0.2.2', 8443)])]);
  const f = c.findings.find((x) => x.rule === 'CLAIM_CONTRADICTED');
  assert.match(f.summary, /connect 192\.0\.2\.2:8443\/tcp \(model run only\)/);
  assert.equal(f.evidence[0].via, 'model');
  assert.equal(c.contradicted[0].behavior.via, 'model');
});

test('a behavior reached by both programs is NOT labelled model-only in the finding', () => {
  const c = compareClaims(claimsOf([]), [tpl([T.tcp('192.0.2.1', 443)]), mdl([T.tcp('192.0.2.1', 443)])]);
  assert.doesNotMatch(c.findings[0].summary, /model run only/);
});

test('extractBehaviors takes both forms in one list, and the labelled ones keep the real exercise:<pkg> origin', () => {
  const got = extractBehaviors([installEvidence([T.read('/etc/passwd')]), mdl([T.tcp('192.0.2.2', 8443)])]);
  assert.deepEqual(got.map((b) => `${b.ref.run}/${b.ref.via ?? '-'}/${b.ref.origin}`), ['install/-/lifecycle:demo:postinstall', 'exercise/model/exercise:demo']);
});

test('via stays inside the documented BehaviorRef shape', () => {
  const c = compareClaims(claimsOf([]), [tpl([T.tcp('192.0.2.1', 443)]), mdl([T.tcp('192.0.2.2', 8443)])]);
  for (const b of c.unexplained) {
    for (const k of Object.keys(b)) assert.ok([...BEHAVIOR_SHAPE.required, ...BEHAVIOR_SHAPE.optional].includes(k), `undocumented field ${k}`);
  }
  assert.deepEqual(JSON.parse(JSON.stringify(c)), c);
});

test('two behaviors that differ in one detail are two behaviors: port, DNS name, program arguments, origin', () => {
  const cases = {
    port: [T.tcp('192.0.2.1', 443), T.tcp('192.0.2.1', 8443)],
    'dns name': [T.dns('a.example.com'), T.dns('b.example.com')],
    'program arguments': [`${T.fork(22)}\n${T.exec(22, '/usr/bin/curl', ['curl', 'http://192.0.2.1/a'])}`, `${T.fork(23)}\n${T.exec(23, '/usr/bin/curl', ['curl', 'http://192.0.2.1/b'])}`],
  };
  for (const [what, [a, b]] of Object.entries(cases)) {
    const c = compareClaims(claimsOf([]), [tpl([a]), mdl([b])]);
    const vias = c.unexplained.filter((x) => x.type !== 'network' || !/DNS resolver/.test(x.summary)).map((x) => x.via).sort();
    assert.deepEqual(vias, ['model', 'template'], `${what}: must not merge`);
  }
  // Same summary, different origin: the origin is part of what was observed.
  const c = compareClaims(claimsOf([]), [{ evidence: exerciseEvidence([T.tcp('192.0.2.1', 443)], 'demo'), program: 'template' }, { evidence: exerciseEvidence([T.tcp('192.0.2.1', 443)], 'other'), program: 'model' }]);
  assert.deepEqual(c.unexplained.map((x) => x.via).sort(), ['model', 'template']);
});

test('a tagged exercise run counts as a provided exercise run (no false "No exercise run was provided" note)', () => {
  const claims = claimsOf([stmt('network', 'does-not', 'runtime', 'never touches the network')]);
  const tagged = compareClaims(claims, [installEvidence([]), tpl([])]);
  assert.ok(!tagged.notes.some((n) => /No exercise run was provided/.test(n)));
  const missing = compareClaims(claims, [installEvidence([])]);
  assert.ok(missing.notes.some((n) => /No exercise run was provided/.test(n)), 'positive control');
});
