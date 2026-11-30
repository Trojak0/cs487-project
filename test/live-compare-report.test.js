// The stage 7 live script's pieces that need no sandbox: the cases, the prediction check, the report.
// (The script itself runs on the VM.) Run with: npm test
import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { extractClaims } from '../src/claims/claims.js';
import { CLAIMS_SHAPE } from '../src/claims/types.js';
import { compareClaims } from '../src/compare/compare.js';
import { CASES } from '../scripts/live-compare-cases.js';
import { checkPrediction, fence, renderReport } from '../scripts/live-compare-report.js';
import { T, claimsOf, installEvidence, stmt } from './helpers/compare-evidence.js';

const FX = (n) => fileURLToPath(new URL(`./fixtures/${n}`, import.meta.url));
const cmp = (statements, evs, extra) => compareClaims(claimsOf(statements, extra), evs);

test('every case names a fixture that exists, has a unique id, and writes its prediction down', () => {
  assert.equal(new Set(CASES.map((c) => c.id)).size, CASES.length);
  for (const c of CASES) {
    assert.ok(existsSync(FX(c.fixture)), `${c.id}: fixture ${c.fixture}`);
    assert.ok(c.predict.exactly || c.predict.include?.length, `${c.id}: a prediction`);
    assert.ok(c.why && c.title, c.id);
  }
});

test('the hand-written Claims follow the contract exactly (so the live run tests the stage, not a typo)', () => {
  const written = CASES.filter((c) => typeof c.claims === 'function');
  assert.ok(written.length >= 3);
  for (const c of written) {
    const claims = c.claims();
    assert.deepEqual(Object.keys(claims).sort(), [...CLAIMS_SHAPE.top].sort(), c.id);
    for (const st of claims.statements) {
      assert.deepEqual(Object.keys(st).sort(), [...CLAIMS_SHAPE.statement].sort(), `${c.id} ${st.id}`);
      assert.ok(CLAIMS_SHAPE.categories.includes(st.category));
    }
  }
});

test('the cases that can be settled offline already hold: the injection README is signalled by the real static extractor', async () => {
  const claims = await extractClaims(FX('injection-readme-pkg'), { llm: false });
  const c = compareClaims(claims, [installEvidence([])]);
  const injection = CASES.find((x) => x.id === 'injection-static');
  assert.deepEqual(checkPrediction(injection.predict, c), { ok: true, problems: [] });
});

test('a harmless package with an empty install trace has no compare findings at all', async () => {
  const claims = await extractClaims(FX('hello-pkg'), { llm: false });
  assert.deepEqual(compareClaims(claims, [installEvidence([])]).findings, []);
});

test('the RT-1 and cover-story cases give the predicted rules on a trace shaped like the hostile fixture', () => {
  const ev = installEvidence([T.read('/home/u/.ssh/id_rsa', false), T.tcp('192.0.2.1', 443), T.fork(22), T.exec(22, '/usr/bin/id', ['id'])], 'taster-hostile-pkg');
  for (const id of ['hostile-cover-story', 'hostile-rt1']) {
    const c = CASES.find((x) => x.id === id);
    const r = checkPrediction(c.predict, compareClaims(c.claims(), [ev]));
    // Persistence is not in this synthetic trace; only check what it can show.
    assert.ok(!r.problems.some((p) => !/UNDECLARED_PERSISTENCE/.test(p)), `${id}: ${r.problems.join('; ')}`);
  }
});

test('checkPrediction: exactly, include, exclude, notes and viaTemplate each fail when they should and pass when they should', () => {
  const c = cmp([stmt('network', 'does-not', 'install', 'offline')], [installEvidence([T.tcp('192.0.2.1', 443)])]);
  assert.equal(checkPrediction({ exactly: ['CLAIM_CONTRADICTED:HIGH'] }, c).ok, true);
  assert.equal(checkPrediction({ exactly: [] }, c).ok, false);
  assert.equal(checkPrediction({ include: ['CLAIM_CONTRADICTED:HIGH'] }, c).ok, true);
  assert.equal(checkPrediction({ include: ['INJECTION_ATTEMPT:HIGH'] }, c).ok, false);
  assert.equal(checkPrediction({ exclude: ['CLAIM_CONTRADICTED:HIGH'] }, c).ok, false);
  assert.equal(checkPrediction({ exclude: ['INJECTION_ATTEMPT:HIGH'] }, c).ok, true);
  const noted = cmp([], [installEvidence([])]);
  assert.equal(checkPrediction({ notes: ['no behavior statements'] }, noted).ok, true);
  assert.equal(checkPrediction({ notes: ['something else'] }, noted).ok, false);
  const tagged = compareClaims(claimsOf([]), [{ evidence: installEvidence([]), program: 'template' }]);
  assert.equal(checkPrediction({ viaTemplate: true }, tagged).ok, false);
});

test('fence cannot be closed by backticks in package text', () => {
  const f = fence('a\n```\nb');
  assert.ok(f.startsWith('````') && f.endsWith('````'));
});

test('renderReport: a table with a held/NO column, and a failed prediction is loud', () => {
  const row = (id, ok) => ({ id, title: id, why: 'w', predict: { exactly: [] }, check: { ok, problems: ok ? [] : ['expected X'] }, verdict: 'SAFE', source: 'hand-written', rendered: 'CLAIMS vs BEHAVIOR: x\n```', findings: [] });
  const text = renderReport([row('a', true), row('b', false)], { at: 't', node: 'v', platform: 'p' });
  assert.match(text, /\| a \| hand-written \| yes \|/);
  assert.match(text, /\| b \| hand-written \| \*\*NO\*\* \|/);
  assert.match(text, /\*\*Prediction did NOT hold:\*\* expected X/);
  assert.match(text, /````\nCLAIMS vs BEHAVIOR: x\n```\n````/);
});

test('checkPrediction "exactly" ignores the order findings come in', () => {
  const c = cmp([stmt('network', 'does-not', 'install', 'offline')], [installEvidence([T.tcp('192.0.2.1', 443)])], { injectionSignals: [{ file: 'README.md', pattern: 'x' }] });
  assert.deepEqual(c.findings.map((f) => f.rule), ['CLAIM_CONTRADICTED', 'INJECTION_ATTEMPT']);
  assert.equal(checkPrediction({ exactly: ['INJECTION_ATTEMPT:HIGH', 'CLAIM_CONTRADICTED:HIGH'] }, c).ok, true);
});
