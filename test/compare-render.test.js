// Stage 7, commit 6: the readable report. Run with: npm test
import assert from 'node:assert/strict';
import test from 'node:test';
import { compareClaims, renderComparison } from '../src/compare/compare.js';
import { T, claimsOf, exerciseEvidence, installEvidence, stmt } from './helpers/compare-evidence.js';

const tpl = (lines) => ({ evidence: exerciseEvidence(lines), program: 'template' });
const mdl = (lines) => ({ evidence: exerciseEvidence(lines), program: 'model' });

test('renderComparison shows the sections in order: contradicted, unexplained, explained, claimed-not-observed, findings, notes', () => {
  const ev = installEvidence([T.tcp('192.0.2.1', 443), T.read('/etc/passwd')]);
  const c = compareClaims(claimsOf([
    stmt('network', 'does-not', 'install', 'works fully offline'),
    stmt('filesystem', 'does', 'install', 'reads configuration files'),
    stmt('process', 'does', 'install', 'builds native code', { programs: ['make'] }),
  ], { injectionSignals: [] }), [ev]);
  const text = renderComparison(c);
  const at = (s) => text.indexOf(s);
  assert.match(text, /^CLAIMS vs BEHAVIOR: demo@1\.0\.0/);
  assert.ok(at('contradicted (1)') < at('unexplained (') && at('unexplained (') < at('explained (1)'), text);
  assert.match(text, /c\d+\s+broken by\s+install\s+network\s+connect 192\.0\.2\.1:443\/tcp\s+\[lifecycle:demo:postinstall\]/);
  assert.match(text, /claimed but not observed: c\d+/);
  assert.match(text, /\[HIGH\] CLAIM_CONTRADICTED/);
});

test('renderComparison says "findings: none" for a clean package and prints notes', () => {
  const c = compareClaims(claimsOf([]), [installEvidence([])]);
  const text = renderComparison(c);
  assert.match(text, /findings: none/);
  assert.match(text, /note: .*no behavior statements/);
});

test('renderComparison shows which program reached a behavior, only when it is known', () => {
  const c = compareClaims(claimsOf([]), [tpl([T.tcp('192.0.2.1', 443)]), mdl([T.tcp('192.0.2.2', 8443)]), installEvidence([T.read('/etc/passwd')])]);
  const lines = renderComparison(c).split('\n');
  assert.ok(lines.some((l) => l.includes('192.0.2.2:8443') && /model/.test(l) && l.includes('via model')));
  assert.ok(lines.some((l) => l.includes('192.0.2.1:443') && l.includes('via template')));
  assert.ok(lines.some((l) => l.includes('read /etc/passwd') && !l.includes('via ')), 'install behavior has no via');
});

test('renderComparison caps long sections with a "+N more" line', () => {
  const lines = Array.from({ length: 5 }, (_, i) => T.tcp(`192.0.2.${i + 1}`, 443, 5 + i));
  const c = compareClaims(claimsOf([]), [installEvidence(lines)]);
  const text = renderComparison(c, { max: 2 });
  assert.match(text, /\.\.\. \+3 more/);
  assert.equal(text.split('\n').filter((l) => /^ {4}install\s+network\s+connect 192\.0\.2\.\d:443/.test(l)).length, 2, 'only max rows are shown');
});

test('nothing below 0x20 (except the joining newlines) or DEL reaches the terminal, whatever the package put in a path, claim or marker', () => {
  const ev = installEvidence([T.read('/tmp/\\33[2Jevil\\nline')]);
  const claims = claimsOf([stmt('filesystem', 'does-not', 'install', 'x\u001b[31m‮y', {})], { injectionSignals: [{ file: 'R\u001bME', pattern: 'a\nb' }] });
  claims.package.name = 'na\u001bme';
  const text = renderComparison(compareClaims(claims, [ev]));
  assert.doesNotMatch(text, /[\x00-\x09\x0b-\x1f\x7f‮]/);
});
