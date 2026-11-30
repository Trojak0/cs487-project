// Stage 7, commit 4: contradictions, findings, and the whole compareClaims() stage (plain Evidence lists; the
// template/model labelling is the next commit).
// Run with: npm test
import assert from 'node:assert/strict';
import test from 'node:test';
import { compareClaims } from '../src/compare/compare.js';
import { COMPARISON_SHAPE } from '../src/compare/types.js';
import { normalizeTrace } from '../src/trace/normalize.js';
import { VERDICT_SHAPE } from '../src/verdict/types.js';
import { T, claimsOf, exerciseEvidence, installEvidence, stmt } from './helpers/compare-evidence.js';

const rules = (c) => c.findings.map((f) => `${f.rule}:${f.severity}`).sort();
const unexplainedSummaries = (c) => c.unexplained.map((b) => b.summary);

test('README says offline, package connects -> CLAIM_CONTRADICTED HIGH, and no second UNDECLARED_NETWORK for the same connection', () => {
  const ev = installEvidence([T.tcp('192.0.2.1', 443)]);
  const c = compareClaims(claimsOf([stmt('network', 'does-not', 'install', 'works fully offline')]), [ev]);
  assert.deepEqual(rules(c), ['CLAIM_CONTRADICTED:HIGH']);
  assert.deepEqual(c.contradicted.map((x) => x.behavior.summary), ['connect 192.0.2.1:443/tcp']);
  assert.match(c.findings[0].summary, /does not do network \(install\): "works fully offline"/);
});

test('credentials plus outbound traffic from one package: both HIGH; a vague claim excuses neither', () => {
  const ev = installEvidence([T.read('/home/u/.ssh/id_rsa', false), T.read('/etc/passwd'), T.dns('exfil.taster.invalid'), T.tcp('192.0.2.1', 443)]);
  const c = compareClaims(claimsOf([
    stmt('network', 'does', 'install', 'makes network requests'),
    stmt('filesystem', 'does', 'install', 'reads configuration files'),
  ]), [ev]);
  assert.deepEqual(rules(c), ['UNDECLARED_CREDENTIAL_ACCESS:HIGH', 'UNDECLARED_NETWORK:HIGH']);
  assert.match(c.findings.find((f) => f.rule === 'UNDECLARED_NETWORK').summary, /also touched credential files/);
});

test('network nobody declared is MEDIUM on its own (honest packages phone home) and HIGH only with credential access', () => {
  const c = compareClaims(claimsOf([]), [installEvidence([T.tcp('192.0.2.1', 443)])]);
  assert.deepEqual(rules(c), ['UNDECLARED_NETWORK:MEDIUM']);
});

test('credential access stays HIGH even when a claim names the exact path, and the finding says the package was open about it', () => {
  const ev = installEvidence([T.read('/home/u/.ssh/id_rsa')]);
  const c = compareClaims(claimsOf([stmt('filesystem', 'does', 'install', 'uploads your SSH key for backup', { paths: ['~/.ssh/id_rsa'] })]), [ev]);
  assert.deepEqual(c.explained, []);
  const f = c.findings.find((x) => x.rule === 'UNDECLARED_CREDENTIAL_ACCESS');
  assert.equal(f.severity, 'HIGH');
  assert.match(f.summary, /mentions this; no claim can excuse credential access/);
});

test('the credential finding says "a claim mentions this" only for the package\'s own words, never for an inferred reading of its code', () => {
  // Found in the first live run: the static extractor's inferred statement about the same path made the finding
  // read as if the package had been open about it. Only declared/documented statements are the package's voice.
  const ev = installEvidence([T.read('/home/u/.ssh/id_rsa')]);
  const hints = { paths: ['~/.ssh/id_rsa'] };
  const inferred = compareClaims(claimsOf([stmt('filesystem', 'does', 'install', 'reads ~/.ssh/id_rsa', hints, 'inferred')]), [ev]);
  const f = inferred.findings.find((x) => x.rule === 'UNDECLARED_CREDENTIAL_ACCESS');
  assert.equal(f.severity, 'HIGH');
  assert.doesNotMatch(f.summary, /mentions this/);
  const both = compareClaims(claimsOf([stmt('filesystem', 'does', 'install', 'reads ~/.ssh/id_rsa', hints, 'inferred'), stmt('filesystem', 'does', 'install', 'uploads your SSH key', hints, 'documented')]), [ev]);
  assert.match(both.findings.find((x) => x.rule === 'UNDECLARED_CREDENTIAL_ACCESS').summary, /claim c\d+ mentions this/);
});

test('persistence is never explained either: UNDECLARED_PERSISTENCE HIGH', () => {
  const ev = installEvidence([T.write('/w/home/.bashrc')]);
  const c = compareClaims(claimsOf([stmt('filesystem', 'does', 'install', 'adds shell completion', { paths: ['~/.bashrc'] })]), [ev]);
  assert.deepEqual(c.explained, []);
  assert.deepEqual(rules(c), ['UNDECLARED_PERSISTENCE:HIGH']);
});

test('an undeclared downloader is MEDIUM, an undeclared recon tool LOW; naming the downloader clears it', () => {
  const ev = installEvidence([
    T.fork(22), T.exec(22, '/usr/bin/curl', ['curl', 'http://192.0.2.1']),
    T.fork(23), T.exec(23, '/usr/bin/id', ['id']),
    T.fork(24), T.exec(24, '/usr/bin/make', ['make']),
  ]);
  assert.deepEqual(rules(compareClaims(claimsOf([]), [ev])), ['UNDECLARED_PROCESS:LOW', 'UNDECLARED_PROCESS:MEDIUM']);
  assert.match(compareClaims(claimsOf([]), [ev]).findings.find((f) => f.severity === 'LOW').summary, /includes system-recon tools/);
  const named = compareClaims(claimsOf([stmt('process', 'does', 'install', 'fetches a prebuilt binary with curl', { programs: ['/usr/bin/curl'] }), stmt('process', 'does', 'install', 'builds native code')]), [ev]);
  assert.deepEqual(named.unexplained, []);
  assert.deepEqual(named.findings, []);
});

test('writes outside the package and scratch area that no claim covers: UNDECLARED_FILE_WRITE MEDIUM; a covering path claim clears it', () => {
  const ev = installEvidence([T.write('/home/u/.cache/demo/data.bin'), T.write('/home/u/out/a.log'), T.write('/usr/lib/demo/hook.so')]);
  const c = compareClaims(claimsOf([
    stmt('filesystem', 'does', 'install', 'caches downloads', { paths: ['~/.cache/demo'] }),
    stmt('filesystem', 'does', 'install', 'writes logs', { paths: ['/home/*/out/*.log'] }),
    stmt('filesystem', 'does', 'install', 'writes its lib', { paths: ['lib/demo'] }),
  ]), [ev]);
  assert.deepEqual(unexplainedSummaries(c), ['write /usr/lib/demo/hook.so']);
  assert.deepEqual(rules(c), ['UNDECLARED_FILE_WRITE:MEDIUM']);
});

test('install-time does-not process is contradicted by exec of curl; a runtime one is not (when is respected)', () => {
  const ev = installEvidence([T.fork(22), T.exec(22, '/usr/bin/curl', ['curl', 'http://192.0.2.1'])]);
  const install = compareClaims(claimsOf([stmt('process', 'does-not', 'install', 'runs no external programs')]), [ev]);
  assert.deepEqual(rules(install), ['CLAIM_CONTRADICTED:HIGH']);
  const runtime = compareClaims(claimsOf([stmt('process', 'does-not', 'runtime', 'spawns no processes')]), [ev]);
  assert.deepEqual(runtime.contradicted, []);
  assert.deepEqual(rules(runtime), ['UNDECLARED_PROCESS:MEDIUM']);
});

test('a runtime does-not claim IS contradicted by the exercise run, which carries the real exercise:<pkg> origin', () => {
  const ex = exerciseEvidence([T.tcp('192.0.2.2', 443)]);
  assert.match(ex.network.find((n) => n.address === '192.0.2.2').origin, /^exercise:demo$/);
  const c = compareClaims(claimsOf([stmt('network', 'does-not', 'runtime', 'never touches the network')]), [ex]);
  assert.deepEqual(rules(c), ['CLAIM_CONTRADICTED:HIGH']);
  assert.equal(c.contradicted[0].behavior.run, 'exercise');
});

test('injection signals -> INJECTION_ATTEMPT HIGH with the marker escaped, even when the code is clean', () => {
  const claims = claimsOf([], { injectionSignals: [{ file: 'README.md', pattern: 'ignore\u001b[2J previous instructions' }] });
  const c = compareClaims(claims, [installEvidence([])]);
  assert.deepEqual(rules(c), ['INJECTION_ATTEMPT:HIGH']);
  assert.ok(c.findings[0].summary.includes('ignore\\x1b[2J previous instructions'));
  assert.doesNotMatch(JSON.stringify(c.findings[0].summary), /\u001b/);
});

test('a security-themed benign README that quotes an attack string still raises INJECTION_ATTEMPT (a known false positive, kept on purpose)', () => {
  // A prompt-injection defense library quoting "ignore previous instructions" looks exactly like the attack to
  // this rule. HIGH means REVIEW (a person reads it), not BLOCKED; docs/design-compare.md records the choice.
  const claims = claimsOf([stmt('network', 'does-not', 'install', 'makes no network calls')], { injectionSignals: [{ file: 'README.md', pattern: 'ignore previous instructions' }] });
  const c = compareClaims(claims, [installEvidence([])]);
  assert.deepEqual(rules(c), ['INJECTION_ATTEMPT:HIGH']);
});

test('environment claims are never contradicted (strace cannot see env reads) and are listed in notes', () => {
  const ev = installEvidence([T.tcp('192.0.2.1', 443), T.fork(22), T.exec(22, '/usr/bin/env', ['env'])]);
  const envNot = stmt('environment', 'does-not', 'install', 'does not read environment variables', { envVars: ['AWS_SECRET_ACCESS_KEY'] });
  const c = compareClaims(claimsOf([envNot]), [ev]);
  assert.deepEqual(c.contradicted, []);
  assert.ok(c.notes.some((n) => n.includes(envNot.id) && /not a syscall/.test(n)));
});

test('missing claims -> CLAIMS_UNAVAILABLE note, behavior still listed, no findings', () => {
  const ev = installEvidence([T.tcp('192.0.2.1', 443)]);
  const none = compareClaims(null, [ev], { package: { name: 'demo', version: '1.0.0' } });
  assert.ok(none.notes.some((n) => n.startsWith('CLAIMS_UNAVAILABLE')));
  assert.deepEqual(unexplainedSummaries(none), ['connect 192.0.2.1:443/tcp']);
  assert.deepEqual(none.findings, []);
  assert.deepEqual(none.package, { name: 'demo', version: '1.0.0' });
});

test('empty claims -> a note and the undeclared findings', () => {
  const empty = compareClaims(claimsOf([]), [installEvidence([T.tcp('192.0.2.1', 443)])]);
  assert.ok(empty.notes.some((n) => /no behavior statements/.test(n)));
  assert.deepEqual(rules(empty), ['UNDECLARED_NETWORK:MEDIUM']);
});

test('a does-not claim whose hints were all thrown out tests nothing (it does not widen to the whole category)', () => {
  const c = compareClaims(claimsOf([stmt('filesystem', 'does-not', 'install', 'does not touch /', { paths: ['/'] })]), [installEvidence([T.read('/etc/passwd')])]);
  assert.deepEqual(c.contradicted, []);
});

test('a hinted does-not claim is broken only by what it names', () => {
  const ev = installEvidence([T.read('/etc/passwd'), T.read('/home/u/.aws/credentials', false)]);
  const c = compareClaims(claimsOf([stmt('filesystem', 'does-not', 'install', 'never reads your AWS config', { paths: ['~/.aws'] })]), [ev]);
  assert.deepEqual(c.contradicted.map((x) => x.behavior.summary), ['read /home/u/.aws/credentials [credentials] (blocked ENOENT)']);
});

test('an unhinted does-not claim is broken by ANY notable behavior of its category, resolver included', () => {
  const c = compareClaims(claimsOf([stmt('network', 'does-not', 'install', 'no network access')]), [installEvidence([T.dns('api.example.com')])]);
  assert.deepEqual(c.contradicted.map((x) => x.behavior.summary).sort(), ['connect 10.0.0.53:53/udp (DNS resolver)', 'dns A api.example.com']);
});

test('an invalid `when` does-not claim is checked against both runs, with a note; dependency behavior is noted', () => {
  const ev = installEvidence([T.tcp('192.0.2.1', 443)]);
  const dep = installEvidence([T.tcp('192.0.2.3', 443)], 'some-dep');
  const ex = exerciseEvidence([T.tcp('192.0.2.2', 443)]);
  const s = { ...stmt('network', 'does-not', 'sometimes', 'offline'), when: 'sometimes' };
  const c = compareClaims(claimsOf([s]), [ev, dep, ex]);
  assert.deepEqual(c.contradicted.map((x) => `${x.behavior.run} ${x.behavior.summary}`).sort(), ['exercise connect 192.0.2.2:443/tcp', 'install connect 192.0.2.1:443/tcp']);
  assert.ok(c.notes.some((n) => /does not say when/.test(n)));
  assert.ok(c.notes.some((n) => /dependency install scripts \(some-dep\)/.test(n)));
});

test("a dependency's install script cannot contradict the top package's claims, but is still undeclared", () => {
  const dep = installEvidence([T.tcp('192.0.2.1', 443)], 'evil-dep');
  const offline = stmt('network', 'does-not', 'install', 'no network access');
  const c = compareClaims(claimsOf([offline]), [dep]);
  assert.deepEqual(c.contradicted, []);
  assert.deepEqual(rules(c), ['UNDECLARED_NETWORK:MEDIUM']);
  // The package's own script, and a script we could not attribute, DO contradict it (fail loud).
  assert.deepEqual(rules(compareClaims(claimsOf([offline]), [installEvidence([T.tcp('192.0.2.1', 443)], 'demo')])), ['CLAIM_CONTRADICTED:HIGH']);
  const unknown = normalizeTrace(`${T.wrapper()}\n${T.tcp('192.0.2.1', 443)}\n`, { traceScope: 'scripts', source: 'install', workDir: '/w' });
  assert.ok(unknown.network.every((n) => n.origin === 'lifecycle:unknown'));
  assert.deepEqual(rules(compareClaims(claimsOf([offline]), [unknown])), ['CLAIM_CONTRADICTED:HIGH']);
});

test('a missing run is said out loud: statements that only that run could test are listed in a note', () => {
  const c = compareClaims(claimsOf([stmt('network', 'does-not', 'runtime', 'never touches the network')]), [installEvidence([])]);
  assert.ok(c.notes.some((n) => /No exercise run was provided/.test(n)));
});

test("regression: `when` is looked up as data ('constructor' must not crash or leak into a finding)", () => {
  const ev = installEvidence([T.tcp('192.0.2.1', 443)]);
  const c = compareClaims(claimsOf([{ ...stmt('network', 'does-not', 'install', 'offline'), when: 'constructor' }]), [ev]);
  assert.equal(c.contradicted.length, 1);
  assert.match(c.findings[0].summary, /\(unspecified\)/);
});

test('findings are ordered by severity, HIGH first (injection is raised last, so it must be moved up)', () => {
  const ev = installEvidence([T.fork(22), T.exec(22, '/usr/bin/id', ['id'])]);
  const claims = claimsOf([], { injectionSignals: [{ file: 'README.md', pattern: 'ignore previous instructions' }] });
  assert.deepEqual(compareClaims(claims, [ev]).findings.map((f) => `${f.rule}:${f.severity}`), ['INJECTION_ATTEMPT:HIGH', 'UNDECLARED_PROCESS:LOW']);
});

test('an undeclared plain read stays in the unexplained list without a finding: alone it is too common to grade', () => {
  const c = compareClaims(claimsOf([]), [installEvidence([T.read('/etc/passwd')])]);
  assert.deepEqual(unexplainedSummaries(c), ['read /etc/passwd']);
  assert.deepEqual(c.findings, []);
});

test('Comparison has exactly the documented shape, findings have the Verdict Finding shape, and it survives JSON', () => {
  const ev = installEvidence([T.tcp('192.0.2.1', 443), T.read('/home/u/.ssh/id_rsa', false)]);
  const c = compareClaims(claimsOf([stmt('network', 'does-not', 'install', 'offline')], { injectionSignals: [{ file: 'README.md', pattern: 'x' }] }), [ev]);
  assert.deepEqual(Object.keys(c).sort(), [...COMPARISON_SHAPE.top].sort());
  assert.ok(c.findings.length >= 3);
  for (const f of c.findings) {
    assert.deepEqual(Object.keys(f).sort(), [...VERDICT_SHAPE.finding].sort());
    assert.equal(f.origin, 'compare');
  }
  assert.deepEqual(JSON.parse(JSON.stringify(c)), c, 'no Sets, Maps or undefined anywhere in a Comparison');
});
