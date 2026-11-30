// Stage 7, commit 3: which claims explain which behavior. The three rules that carry the security weight
// (a vague claim excuses only low-risk behavior; credentials and persistence are never excused; an `inferred`
// statement never excuses anything, RT-1) each have a test with a positive control, so the rule is not vacuous.
// Run with: npm test
import assert from 'node:assert/strict';
import test from 'node:test';
import { extractBehaviors, matchClaims } from '../src/compare/compare.js';
import { T, claimsOf, exerciseEvidence, installEvidence, stmt } from './helpers/compare-evidence.js';

const match = (claims, evs, opts) => matchClaims(claims, extractBehaviors(evs), opts);
const explainedSummaries = (m) => m.explained.map((x) => x.behavior.summary);
const unexplainedSummaries = (m) => m.unexplained.map((b) => b.ref.summary);

test('honest network package: claims api.example.com:443, looks it up -> explained, nothing left over', () => {
  // In the sandbox the lookup fails (no egress), so an honest client never gets as far as a connection.
  const ev = installEvidence([T.dns('api.example.com')]);
  const m = match(claimsOf([stmt('network', 'does', 'install', 'downloads its binary from api.example.com', { hosts: ['https://api.example.com/v1'], ports: [443] })]), [ev]);
  assert.deepEqual(m.unexplained, []);
  assert.deepEqual(explainedSummaries(m).sort(), ['connect 10.0.0.53:53/udp (DNS resolver)', 'dns A api.example.com']);
  assert.deepEqual(m.unobserved, []);
});

test('a package that names an IP and port: the connection is explained', () => {
  const ev = installEvidence([T.tcp('192.0.2.10', 8443)]);
  const m = match(claimsOf([stmt('network', 'does', 'install', 'reports to the license server', { hosts: ['192.0.2.10'], ports: [8443] })]), [ev]);
  assert.deepEqual(explainedSummaries(m), ['connect 192.0.2.10:8443/tcp']);
});

test('a host NAME claim does not excuse a raw-IP connection, even right after looking that name up', () => {
  const ev = installEvidence([T.dns('api.example.com'), T.tcp('192.0.2.10', 443)]);
  const m = match(claimsOf([stmt('network', 'does', 'install', 'talks to api.example.com', { hosts: ['api.example.com'], ports: [443] })]), [ev]);
  assert.deepEqual(unexplainedSummaries(m), ['connect 192.0.2.10:443/tcp']);
});

test('a vague "does network" / "reads files" claim must NOT explain a credential read or an unknown host', () => {
  const ev = installEvidence([T.read('/home/u/.ssh/id_rsa', false), T.read('/etc/passwd'), T.dns('exfil.taster.invalid'), T.tcp('192.0.2.1', 443)]);
  const m = match(claimsOf([
    stmt('network', 'does', 'install', 'makes network requests'),
    stmt('filesystem', 'does', 'install', 'reads configuration files'),
  ]), [ev]);
  for (const s of ['read /home/u/.ssh/id_rsa [credentials] (blocked ENOENT)', 'connect 192.0.2.1:443/tcp', 'dns A exfil.taster.invalid']) {
    assert.ok(unexplainedSummaries(m).includes(s), `${s} must stay unexplained`);
  }
  // Positive control: the same vague claims DO explain low-risk behavior, so the rule above is not vacuous.
  assert.ok(explainedSummaries(m).includes('read /etc/passwd'));
  assert.ok(explainedSummaries(m).includes('connect 10.0.0.53:53/udp (DNS resolver)'));
});

test('credential access is never explained, even by a claim that names the exact path ("I upload your SSH key")', () => {
  const ev = installEvidence([T.read('/home/u/.ssh/id_rsa')]);
  const m = match(claimsOf([stmt('filesystem', 'does', 'install', 'uploads your SSH key for backup', { paths: ['~/.ssh/id_rsa'] })]), [ev]);
  assert.deepEqual(m.explained, []);
  assert.equal(m.unexplained.length, 1);
});

test('persistence is never explained either', () => {
  const ev = installEvidence([T.write('/w/home/.bashrc')]);
  const m = match(claimsOf([stmt('filesystem', 'does', 'install', 'adds shell completion', { paths: ['~/.bashrc'] })]), [ev]);
  assert.deepEqual(m.explained, []);
  assert.equal(m.unexplained.length, 1);
});

test('a downloader must be NAMED to be explained; a vague process claim covers make and id but not curl', () => {
  const ev = installEvidence([
    T.fork(22), T.exec(22, '/usr/bin/curl', ['curl', 'http://192.0.2.1']),
    T.fork(23), T.exec(23, '/usr/bin/id', ['id']),
    T.fork(24), T.exec(24, '/usr/bin/make', ['make']),
  ]);
  const vague = match(claimsOf([stmt('process', 'does', 'install', 'builds native code')]), [ev]);
  assert.deepEqual(unexplainedSummaries(vague), ['exec curl http://192.0.2.1']);
  const named = match(claimsOf([stmt('process', 'does', 'install', 'fetches a prebuilt binary with curl', { programs: ['/usr/bin/curl'] }), stmt('process', 'does', 'install', 'builds native code')]), [ev]);
  assert.deepEqual(named.unexplained, []);
});

test('environment statements cannot be checked: noted, and never "unobserved"', () => {
  const ev = installEvidence([T.tcp('192.0.2.1', 443)]);
  const envNot = stmt('environment', 'does-not', 'install', 'does not read environment variables', { envVars: ['AWS_SECRET_ACCESS_KEY'] });
  const envDoes = stmt('environment', 'does', 'runtime', 'reads HTTP_PROXY', { envVars: ['HTTP_PROXY'] });
  const m = match(claimsOf([envNot, envDoes]), [ev]);
  assert.ok(!m.unobserved.includes(envDoes.id), 'an unobservable claim is not "unobserved"');
  assert.ok(m.notes.some((n) => n.includes(envNot.id) && /not a syscall/.test(n)));
  assert.ok(m.notes.some((n) => n.includes(envDoes.id)));
});

test('no statements -> a note, and every notable behavior is unexplained', () => {
  const m = match(claimsOf([]), [installEvidence([T.tcp('192.0.2.1', 443)])]);
  assert.ok(m.notes.some((n) => /no behavior statements/.test(n)));
  assert.deepEqual(unexplainedSummaries(m), ['connect 192.0.2.1:443/tcp']);
});

test('host hints match by suffix; a one-label or wildcard hint is ignored with a note', () => {
  const ev = installEvidence([T.dns('cdn.api.example.com'), T.dns('evil.example.net', '10.0.0.53', 10)]);
  const m = match(claimsOf([stmt('network', 'does', 'install', 'uses the example CDN', { hosts: ['*.example.com', 'net', '*'] })]), [ev]);
  assert.ok(explainedSummaries(m).includes('dns A cdn.api.example.com'));
  assert.ok(unexplainedSummaries(m).includes('dns A evil.example.net'));
  assert.equal(m.notes.filter((n) => /hint .* was ignored/.test(n)).length, 2);
});

test('path hints: ~ expands to a home, globs work, and a relative hint cannot excuse a system write', () => {
  const ev = installEvidence([T.write('/home/u/.cache/demo/data.bin'), T.write('/home/u/out/a.log'), T.write('/usr/lib/demo/hook.so')]);
  const m = match(claimsOf([
    stmt('filesystem', 'does', 'install', 'caches downloads', { paths: ['~/.cache/demo'] }),
    stmt('filesystem', 'does', 'install', 'writes logs', { paths: ['/home/*/out/*.log'] }),
    stmt('filesystem', 'does', 'install', 'writes its lib', { paths: ['lib/demo'] }),
  ]), [ev]);
  assert.deepEqual(explainedSummaries(m).sort(), ['write /home/u/.cache/demo/data.bin', 'write /home/u/out/a.log']);
  assert.deepEqual(unexplainedSummaries(m), ['write /usr/lib/demo/hook.so']);
});

test('a statement with an invalid `when` is checked against both runs, with a note', () => {
  const ev = installEvidence([T.tcp('192.0.2.1', 443)]);
  const ex = exerciseEvidence([T.tcp('192.0.2.2', 443)]);
  const s = { ...stmt('network', 'does', 'sometimes', 'talks to 192.0.2.1 and 192.0.2.2', { hosts: ['192.0.2.1', '192.0.2.2'] }), when: 'sometimes' };
  const m = match(claimsOf([s]), [ev, ex]);
  assert.equal(m.explained.length, 2);
  assert.ok(m.notes.some((n) => /does not say when/.test(n)));
});

test('`when` limits a statement to its run: an install claim does not explain exercise behavior', () => {
  const ex = exerciseEvidence([T.tcp('192.0.2.10', 8443)]);
  const m = match(claimsOf([stmt('network', 'does', 'install', 'reports to the license server', { hosts: ['192.0.2.10'], ports: [8443] })]), [ex]);
  assert.deepEqual(m.explained, []);
  assert.equal(m.unexplained.length, 1);
  // Positive control: the same statement for runtime does explain it.
  const m2 = match(claimsOf([stmt('network', 'does', 'runtime', 'reports to the license server', { hosts: ['192.0.2.10'], ports: [8443] })]), [ex]);
  assert.equal(m2.explained.length, 1);
});

test('hostile statements do not crash the stage: bad ones are skipped with a note', () => {
  const ev = installEvidence([T.tcp('192.0.2.1', 443)]);
  const m = match(claimsOf([null, { id: 'x', category: 'telepathy', polarity: 'does' }, { ...stmt('network', 'does', 'install', 't'), hints: { hosts: [42, null], ports: ['443', 70000] } }]), [ev]);
  assert.equal(m.notes.filter((n) => /was skipped/.test(n)).length, 2);
  assert.deepEqual(unexplainedSummaries(m), ['connect 192.0.2.1:443/tcp']);
});

test("regression: `when` is looked up as data, not as an object key ('constructor' must not crash)", () => {
  const ev = installEvidence([T.tcp('192.0.2.1', 443)]);
  const m = match(claimsOf([{ ...stmt('network', 'does', 'install', 'talks to the box', { hosts: ['192.0.2.1'] }), when: 'constructor' }]), [ev]);
  assert.equal(m.statements[0].when, 'unspecified');
  assert.equal(m.explained.length, 1);
});

test('regression: a path hint built to backtrack (many ** segments) is refused, and fast', () => {
  const ev = installEvidence([T.write(`/home/u/${'a/'.repeat(60)}b`)]);
  const hint = `/home/${'**/'.repeat(30)}x`;
  const t0 = performance.now();
  const m = match(claimsOf([stmt('filesystem', 'does', 'install', 'writes', { paths: [hint] })]), [ev]);
  assert.ok(performance.now() - t0 < 500, 'matching must not blow up');
  assert.ok(m.notes.some((n) => /path hint .* was ignored/.test(n)));
});

// ---- RT-1: only the package's own words can explain what it did --------------------------------------------------
test('RT-1: an inferred statement with the exact hints does not explain; the same words as documented do', () => {
  const ev = installEvidence([T.tcp('192.0.2.1', 443)]);
  const hints = { hosts: ['192.0.2.1'], ports: [443] };
  const text = 'opens a TCP socket to 192.0.2.1:443';
  const inferred = match(claimsOf([stmt('network', 'does', 'install', text, hints, 'inferred')]), [ev]);
  assert.deepEqual(inferred.explained, []);
  assert.deepEqual(unexplainedSummaries(inferred), ['connect 192.0.2.1:443/tcp']);
  for (const basis of ['documented', 'declared']) {
    const own = match(claimsOf([stmt('network', 'does', 'install', text, hints, basis)]), [ev]);
    assert.equal(own.explained.length, 1, `${basis} must explain (positive control)`);
    assert.deepEqual(own.unexplained, []);
  }
});

test('RT-1: when an inferred and a documented statement both match, the documented one gets the credit', () => {
  const ev = installEvidence([T.tcp('192.0.2.1', 443)]);
  const hints = { hosts: ['192.0.2.1'], ports: [443] };
  const inf = stmt('network', 'does', 'install', 'model reading', hints, 'inferred');
  const doc = stmt('network', 'does', 'install', 'README says so', hints, 'documented');
  const m = match(claimsOf([inf, doc]), [ev]);
  assert.deepEqual(m.explained.map((x) => x.statementId), [doc.id]);
});

test('RT-1: behavior that only an inferred statement matches is said out loud in a note', () => {
  const ev = installEvidence([T.tcp('192.0.2.1', 443)]);
  const inf = stmt('network', 'does', 'install', 'opens a socket to 192.0.2.1', { hosts: ['192.0.2.1'] }, 'inferred');
  const m = match(claimsOf([inf]), [ev]);
  const n = m.notes.filter((x) => /inferred/.test(x));
  assert.equal(n.length, 1);
  assert.ok(n[0].includes(inf.id), 'the note names the statement');
  // No note when nothing matched the inferred statement.
  const quiet = match(claimsOf([stmt('network', 'does', 'install', 'opens a socket to 192.0.2.99', { hosts: ['192.0.2.99'] }, 'inferred')]), [ev]);
  assert.ok(!quiet.notes.some((x) => /inferred/.test(x)));
});

test('RT-1 does not reach credentials: an inferred statement naming one explains nothing either way', () => {
  const ev = installEvidence([T.read('/home/u/.ssh/id_rsa')]);
  const m = match(claimsOf([stmt('filesystem', 'does', 'install', 'reads ~/.ssh/id_rsa', { paths: ['~/.ssh/id_rsa'] }, 'inferred')]), [ev]);
  assert.deepEqual(m.explained, []);
  assert.ok(!m.notes.some((x) => /inferred/.test(x)), 'forbidden behavior is not excusable by any basis, so no "inferred" note either');
});

test('a host hint covers the name and its subdomains, not a different name that merely ends the same way', () => {
  const ev = installEvidence([T.dns('badexample.com'), T.dns('www.example.com', '10.0.0.53', 10)]);
  const m = match(claimsOf([stmt('network', 'does', 'install', 'talks to example.com', { hosts: ['example.com'] })]), [ev]);
  assert.ok(explainedSummaries(m).includes('dns A www.example.com'), 'positive control: a subdomain is covered');
  assert.deepEqual(unexplainedSummaries(m), ['dns A badexample.com']);
});

test('the resolver connection is covered by a claim that names a host NAME, not by one that names only an IP', () => {
  const ev = installEvidence([T.dns('api.example.com')]);
  const ipOnly = match(claimsOf([stmt('network', 'does', 'install', 'talks to the license box', { hosts: ['192.0.2.10'] })]), [ev]);
  assert.ok(!explainedSummaries(ipOnly).includes('connect 10.0.0.53:53/udp (DNS resolver)'));
  // Positive control: naming the host (which implies resolving it) covers the resolver.
  const named = match(claimsOf([stmt('network', 'does', 'install', 'talks to api.example.com', { hosts: ['api.example.com'] })]), [ev]);
  assert.ok(explainedSummaries(named).includes('connect 10.0.0.53:53/udp (DNS resolver)'));
});

test('when a vague and a hinted claim both fit, the hinted (more specific) one gets the credit, whatever the order', () => {
  const ev = installEvidence([T.read('/etc/passwd')]);
  const vague = stmt('filesystem', 'does', 'install', 'reads configuration files');
  const hinted = stmt('filesystem', 'does', 'install', 'reads the user list', { paths: ['/etc/passwd'] });
  const m = match(claimsOf([vague, hinted]), [ev]);
  assert.deepEqual(m.explained.map((x) => x.statementId), [hinted.id]);
  assert.deepEqual(m.unobserved, [vague.id], 'the vague claim got no credit, so it is not "observed"');
});
