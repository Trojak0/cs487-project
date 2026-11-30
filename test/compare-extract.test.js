// Stage 7, commit 2: behavior extraction. Which entries of an Evidence record are "notable behavior of the
// package", and whose doing counts. Matching and findings come in later commits.
// Run with: npm test
import assert from 'node:assert/strict';
import test from 'node:test';
import { extractBehaviors } from '../src/compare/compare.js';
import { normalizeTrace } from '../src/trace/normalize.js';
import { T, exerciseEvidence, installEvidence, line } from './helpers/compare-evidence.js';

const summaries = (list) => extractBehaviors(list).map((b) => `${b.ref.type} ${b.ref.summary}`);

test('extraction keeps only notable package behavior: no node, no sh -c wrapper, no stat noise, no loopback', () => {
  const ev = installEvidence([
    line('newfstatat(AT_FDCWD</w>, "/tmp", {st_mode=S_IFDIR|0777, st_size=4096, ...}, 0) = 0'),
    T.read('/usr/lib/libc.so.6'),
    T.read('/w/install/node_modules/demo/package.json'),
    T.write('/w/install/node_modules/demo/marker.txt'),
    T.read('/etc/passwd'),
    T.tcp('127.0.0.1', 8080),
    T.fork(21),
    T.exec(21, '/usr/bin/node', ['node', 'helper.js']),
    T.fork(22),
    T.exec(22, '/usr/bin/curl', ['curl', '-s', 'http://192.0.2.1/x']),
  ]);
  assert.deepEqual(summaries([ev]), ['file read /etc/passwd', 'process exec curl -s http://192.0.2.1/x']);
});

test('install runs count only lifecycle origins: npm\'s own reads are baseline', () => {
  const install = normalizeTrace(`${T.read('/etc/hostname')}\n`, { traceScope: 'all', source: 'install', workDir: '/w' });
  assert.equal(install.files[0].origin, 'npm');
  assert.equal(extractBehaviors([install]).length, 0);
});

test('install runs keep lifecycle:unknown: an unlabelled script is judged, never dropped (fail loud)', () => {
  const ev = installEvidence([T.read('/etc/hostname')], 'demo');
  // Same trace, but the script's pid is not known to the normalizer: the label becomes lifecycle:unknown.
  const unknown = normalizeTrace(`${T.wrapper()}\n${T.read('/etc/hostname')}\n`, { traceScope: 'scripts', source: 'install', workDir: '/w', installDir: '/w/install' });
  assert.match(unknown.files[0].origin, /^lifecycle:unknown/);
  assert.equal(extractBehaviors([unknown]).length, 1);
  assert.equal(extractBehaviors([ev]).length, 1);
});

test('exercise runs count every origin but npm, with real labels: exercise:<pkg> and exercise:unknown', () => {
  const lines = [T.read('/usr/lib/x.so'), T.read('/w/scratch.txt'), T.read('/etc/hostname'), T.tcp('192.0.2.7', 443)];
  for (const pkg of ['demo', null]) {
    const ex = pkg ? exerciseEvidence(lines, pkg) : normalizeTrace(`${lines.join('\n')}\n`, { source: 'exercise', workDir: '/w', installDir: '/w/install' });
    assert.match(ex.files[0].origin, pkg ? /^exercise:demo$/ : /^exercise:unknown$/);
    const got = extractBehaviors([ex]).map((b) => `${b.ref.run} ${b.ref.summary}`);
    assert.deepEqual(got, ['exercise read /etc/hostname', 'exercise connect 192.0.2.7:443/tcp']);
  }
});

test('a missing origin label never makes evidence disappear', () => {
  const ex = exerciseEvidence([T.read('/etc/hostname')]);
  const stripped = { ...ex, files: ex.files.map(({ origin, ...rest }) => rest) };
  assert.equal(extractBehaviors([stripped]).length, 1);
});

test('summaries escape package-controlled text (terminal escapes, newlines, bidi overrides)', () => {
  const ev = installEvidence([T.read('/tmp/\\33[2Jevil\\nline')]);
  const [b] = extractBehaviors([ev]);
  assert.equal(b.ref.summary, 'read /tmp/\\x1b[2Jevil\\x0aline');
});

test('writes to pseudo-devices (/dev/null) are not behavior; a write under /usr is', () => {
  const ev = installEvidence([T.write('/dev/null'), T.write('/usr/local/bin/demo')]);
  assert.deepEqual(extractBehaviors([ev]).map((b) => b.ref.summary), ['write /usr/local/bin/demo']);
});

test('a credential path is forbidden-risk behavior even when the read failed (attempts count)', () => {
  const ev = installEvidence([T.read('/root/.ssh/id_rsa', false)]);
  const [b] = extractBehaviors([ev]);
  assert.equal(b.risk, 'forbidden');
  assert.match(b.ref.summary, /blocked ENOENT/);
});

test('DNS names and non-loopback sockets are high-risk until a claim names them; the resolver itself is low', () => {
  const ev = installEvidence([T.dns('api.example.com'), T.tcp('192.0.2.10', 8443)]);
  const risks = Object.fromEntries(extractBehaviors([ev]).map((b) => [b.ref.summary, b.risk]));
  assert.deepEqual(risks, {
    'connect 10.0.0.53:53/udp (DNS resolver)': 'low',
    'dns A api.example.com': 'high',
    'connect 192.0.2.10:8443/tcp': 'high',
  });
});

test("an exercise run does not count npm's own origin: only the package's program is the package's doing", () => {
  const ex = exerciseEvidence([T.read('/etc/hostname'), T.read('/etc/passwd')]);
  const [first, ...rest] = ex.files;
  const mixed = { ...ex, files: [{ ...first, origin: 'npm' }, ...rest] };
  assert.deepEqual(extractBehaviors([mixed]).map((b) => b.ref.summary), ['read /etc/passwd']);
});
