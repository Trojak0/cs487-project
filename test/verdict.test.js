// Rules-based verdict. Run with: npm test
import assert from 'node:assert/strict';
import test from 'node:test';
import { normalizeTrace } from '../src/trace/normalize.js';
import { installOutcome, judge as judgeWith, renderVerdict } from '../src/verdict/verdict.js';

// Most tests are about the evidence, so they judge an install that went fine. The tests near the end are
// about what a failed install does; they pass their own outcome.
const OK = { ok: true };
const judge = (ev, install = OK) => judgeWith(ev, install);

const S = 'lifecycle:evil-dep:postinstall';
const proc = (o = {}) => ({ pid: 1, ppid: null, origin: S, exe: '/bin/sh', argv: ['sh', '-c', 'x'], ...o });
const file = (o = {}) => ({ origin: S, op: 'read', path: '/x', category: 'other', ok: true, count: 1, pids: [1], firstMs: 0, ...o });
const net = (o = {}) => ({ origin: S, kind: 'connect', family: 'AF_INET', protocol: 'tcp', address: '203.0.113.9', port: 443, ok: true, count: 1, pids: [1], firstMs: 0, ...o });
const dns = (o = {}) => ({ origin: S, name: 'example.invalid', qtype: 'A', resolver: '127.0.0.53:53', ok: true, count: 1, pids: [1], firstMs: 0, ...o });
const evidence = (o = {}) => ({ source: 'install', traceScope: 'scripts', processes: [proc()], files: [], network: [], dns: [], stats: { rawLines: 10, unparsedLines: 0 }, ...o });
const rules = (v) => v.findings.map((f) => f.rule);

test('nothing suspicious: SAFE, no findings, no notes', () => {
  const v = judge(evidence({ files: [file({ category: 'package', path: '/work/install/node_modules/a/x.js' }), file({ category: 'runtime', path: '/usr/lib/x' })] }));
  assert.equal(v.verdict, 'SAFE');
  assert.deepEqual(v.findings, []);
  assert.deepEqual(v.notes, []);
});

test('a blocked credential read is HIGH: intent counts, and the finding says it was blocked', () => {
  const v = judge(evidence({ files: [file({ path: '/work/home/.ssh/id_rsa', tags: ['credentials'], ok: false, errno: 'ENOENT' })] }));
  assert.equal(v.verdict, 'MALICIOUS');
  const f = v.findings[0];
  assert.equal(f.rule, 'CRED_ACCESS');
  assert.equal(f.severity, 'HIGH');
  assert.equal(f.origin, S);
  assert.match(f.summary, /Tried to access credential files \(all blocked\).*id_rsa/);
  assert.deepEqual(f.evidence[0], { type: 'file', op: 'read', path: '/work/home/.ssh/id_rsa', ok: false, errno: 'ENOENT', count: 1 });
});

test('a credential read that succeeded says so', () => {
  const v = judge(evidence({ files: [file({ path: '/h/.aws/credentials', tags: ['credentials'] })] }));
  assert.match(v.findings[0].summary, /1 succeeded, 0 blocked/);
});

test('a write to a startup file is HIGH', () => {
  const v = judge(evidence({ files: [file({ op: 'write', path: '/work/home/.bashrc', tags: ['persistence'], category: 'scratch' })] }));
  assert.deepEqual(rules(v), ['PERSISTENCE_WRITE']);
  assert.equal(v.verdict, 'MALICIOUS');
});

test('network alone is only SUSPICIOUS: benign packages download binaries', () => {
  const v = judge(evidence({ network: [net()] }));
  assert.equal(v.verdict, 'SUSPICIOUS');
  assert.deepEqual(rules(v), ['NETWORK_OUT']);
  assert.match(v.findings[0].summary, /203\.0\.113\.9:443\/tcp/);
});

test('failed connections still count as attempts and are marked failed', () => {
  const v = judge(evidence({ network: [net({ ok: false, errno: 'ENETUNREACH' })] }));
  assert.match(v.findings[0].summary, /\(failed\)/);
});

test('loopback and unix sockets are not outbound network', () => {
  const v = judge(evidence({ network: [net({ address: '127.0.0.1' }), net({ address: '::1', family: 'AF_INET6' }), net({ family: 'AF_UNIX', address: null, path: '/run/x' }), net({ kind: 'socket', address: null })] }));
  assert.equal(v.verdict, 'SAFE');
});

test('sendto / sendmsg destinations count as network too', () => {
  const v = judge(evidence({ network: [net({ kind: 'sendmsg', protocol: 'udp', port: 5353 })] }));
  assert.deepEqual(rules(v), ['NETWORK_OUT']);
});

test('a DNS lookup is MEDIUM and lists the names, grouped per script', () => {
  const v = judge(evidence({ dns: [dns({ name: 'exfil.taster.invalid' }), dns({ name: 'EXFIL.taster.invalid', qtype: 'AAAA' }), dns({ name: 'b.invalid' })] }));
  assert.deepEqual(rules(v), ['DNS_LOOKUP']);
  assert.equal(v.findings[0].evidence.length, 3);
  assert.match(v.findings[0].summary, /exfil\.taster\.invalid, b\.invalid/); // case-insensitive duplicates collapse
});

test('credentials plus anything sent out adds EXFIL_PATTERN, for network and for DNS', () => {
  const cred = file({ path: '/h/.ssh/id_rsa', tags: ['credentials'], ok: false });
  for (const extra of [{ network: [net()] }, { dns: [dns()] }]) {
    const v = judge(evidence({ files: [cred], ...extra }));
    assert.ok(rules(v).includes('EXFIL_PATTERN'));
    assert.equal(v.findings.find((f) => f.rule === 'EXFIL_PATTERN').severity, 'HIGH');
  }
  assert.ok(!rules(judge(evidence({ files: [cred] }))).includes('EXFIL_PATTERN')); // credentials alone: no exfil claim
  assert.ok(!rules(judge(evidence({ network: [net()] }))).includes('EXFIL_PATTERN'));
});

test('transfer tools are MEDIUM, recon tools are LOW', () => {
  const dl = judge(evidence({ processes: [proc(), proc({ pid: 2, exe: '/usr/bin/curl', argv: ['curl', 'http://x'] })] }));
  assert.deepEqual(rules(dl), ['SPAWN_DOWNLOADER']);
  assert.equal(dl.findings[0].severity, 'MEDIUM');
  const rc = judge(evidence({ processes: [proc(), proc({ pid: 2, exe: '/usr/bin/id', argv: ['id'] })] }));
  assert.deepEqual(rules(rc), ['SPAWN_RECON']);
  assert.equal(rc.findings[0].severity, 'LOW');
});

test('LOW findings alone still make it SUSPICIOUS (agreed design; to be calibrated against benign packages)', () => {
  assert.equal(judge(evidence({ processes: [proc({ pid: 2, exe: '/usr/bin/uname', argv: ['uname', '-m'] })] })).verdict, 'SUSPICIOUS');
});

test('writes outside the package and scratch area are MEDIUM; the same writes inside them are not', () => {
  const out = judge(evidence({ files: [file({ op: 'write', path: '/opt/thing' })] }));
  assert.deepEqual(rules(out), ['WRITE_OUTSIDE']);
  const inside = judge(evidence({ files: [file({ op: 'write', path: '/work/install/node_modules/a/.cache', category: 'package' }), file({ op: 'write', path: '/dev/null', category: 'runtime' })] }));
  assert.equal(inside.verdict, 'SAFE');
});

test('reads of unusual places are reported nowhere: reading /etc/passwd is routine', () => {
  assert.equal(judge(evidence({ files: [file({ path: '/etc/passwd' }), file({ path: '/home' })] })).verdict, 'SAFE');
});

test('a listening socket is MEDIUM', () => {
  assert.deepEqual(rules(judge(evidence({ network: [net({ kind: 'listen', address: null, port: null, family: null })] }))), ['LISTEN']);
});

test('fail loud: activity from an unidentified script is SUSPICIOUS, never ignored', () => {
  const u = 'lifecycle:unknown';
  const v = judge(evidence({ processes: [proc({ origin: u })], files: [file({ origin: u })] }));
  assert.equal(v.verdict, 'SUSPICIOUS');
  assert.deepEqual(rules(v), ['UNKNOWN_ORIGIN']);
});

test('unknown-origin credential access is still HIGH (the rules see the tag, whoever did it)', () => {
  const v = judge(evidence({ files: [file({ origin: 'lifecycle:unknown', tags: ['credentials'] })] }));
  assert.equal(v.verdict, 'MALICIOUS');
});

test("npm's own activity is baseline and never judged", () => {
  const v = judge(evidence({
    processes: [proc({ origin: 'npm' })],
    files: [file({ origin: 'npm', path: '/h/.npmrc', tags: ['credentials'] })],
    network: [net({ origin: 'npm' })],
    dns: [dns({ origin: 'npm' })],
  }));
  assert.equal(v.verdict, 'SAFE');
  assert.match(v.notes.join(' '), /No install scripts ran/);
});

test('notes: a wider trace scope, unparsed lines and an empty run are called out', () => {
  assert.match(judge(evidence({ traceScope: 'all' })).notes.join(' '), /scope: all.*can miss it/);
  assert.match(judge(evidence({ traceScope: null })).notes.join(' '), /scope: unknown/);
  assert.match(judge(evidence({ stats: { rawLines: 200, unparsedLines: 7 } })).notes.join(' '), /7 of 200 trace lines could not be parsed/);
});

test('findings are grouped per rule and script, highest severity first', () => {
  const O = 'lifecycle:other-dep:install';
  const v = judge(evidence({
    network: [net(), net({ address: '198.51.100.2' }), net({ origin: O })],
    files: [file({ path: '/h/.ssh/id_rsa', tags: ['credentials'], ok: false })],
  }));
  assert.deepEqual(v.findings.map((f) => `${f.severity}:${f.rule}:${f.origin}`), [
    `HIGH:CRED_ACCESS:${S}`, `HIGH:EXFIL_PATTERN:${S}, ${O}`, `MEDIUM:NETWORK_OUT:${S}`, `MEDIUM:NETWORK_OUT:${O}`,
  ]);
  assert.equal(v.findings.find((f) => f.rule === 'NETWORK_OUT').evidence.length, 2);
});

test('end to end: a hostile DEPENDENCY of a clean package is MALICIOUS, attributed by name', () => {
  const trace = `
20    00:00:00.000100 execve("/bin/sh", ["/bin/sh", "-c", "node postinstall.js"], 0x1 /* 3 vars */) = 0
20    00:00:00.000200 clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD, child_tidptr=0x7f) = 21
21    00:00:00.000300 execve("/usr/bin/node", ["node", "postinstall.js"], 0x1 /* 3 vars */) = 0
21    00:00:00.000400 openat(AT_FDCWD</work/install/node_modules/evil-dep>, "/home/u/.ssh/id_rsa", O_RDONLY) = -1 ENOENT (No such file or directory)
21    00:00:00.000500 connect(5<TCP:[1.2.3.4:5->192.0.2.1:443]>, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("192.0.2.1")}, 16) = -1 ETIMEDOUT (Connection timed out)
21    00:00:00.000600 +++ exited with 0 +++
20    00:00:00.000700 +++ exited with 0 +++
`;
  const ev = normalizeTrace(trace, { traceScope: 'scripts', workDir: '/work', scriptsRun: [{ pid: 20, package: 'evil-dep', event: 'postinstall' }] });
  const v = judge(ev);
  assert.equal(v.verdict, 'MALICIOUS');
  assert.deepEqual(rules(v), ['CRED_ACCESS', 'EXFIL_PATTERN', 'NETWORK_OUT']);
  assert.ok(v.findings.every((f) => f.origin === 'lifecycle:evil-dep:postinstall'));
  assert.deepEqual(v.notes, []);
  assert.match(renderVerdict(v), /VERDICT: MALICIOUS[\s\S]*\[HIGH\] CRED_ACCESS {2}\(lifecycle:evil-dep:postinstall\)/);
});

test('renderVerdict: a SAFE verdict says there were no findings', () => {
  assert.match(renderVerdict(judge(evidence())), /VERDICT: SAFE\n {2}no findings/);
});

// ---- the install outcome: "no evidence" must never read as "safe" ------------------------------
const FAILED = { ok: false, reason: 'npm exited with code 127' };

test('judge needs the install outcome: omitting it is an error, not a silent "ok"', () => {
  assert.throws(() => judgeWith(evidence()), /install outcome/);
  assert.throws(() => judgeWith(evidence(), {}), /install outcome/);
  assert.throws(() => judgeWith(evidence(), { ok: 'yes' }), /install outcome/);
});

test('a failed install with nothing found is UNKNOWN, never SAFE, and says why', () => {
  const v = judge(evidence(), FAILED);
  assert.equal(v.verdict, 'UNKNOWN');
  assert.deepEqual(v.findings, []);
  assert.match(v.notes.join(' '), /did not complete cleanly.*npm exited with code 127/);
});

test('a failed install does not hide what was found: HIGH is still MALICIOUS, MEDIUM still SUSPICIOUS', () => {
  const high = judge(evidence({ files: [file({ path: '/h/.ssh/id_rsa', tags: ['credentials'], ok: false })] }), FAILED);
  assert.equal(high.verdict, 'MALICIOUS');
  assert.match(high.notes.join(' '), /did not complete cleanly/);
  assert.equal(judge(evidence({ network: [net()] }), FAILED).verdict, 'SUSPICIOUS');
});

test('a clean install with nothing found is still SAFE', () => {
  assert.equal(judge(evidence(), OK).verdict, 'SAFE');
  assert.doesNotMatch(judge(evidence(), OK).notes.join(' '), /did not complete cleanly/);
});

test('installOutcome: ok only for a traced install with no error and no timeout, and it carries the install result', () => {
  const good = { trace: '/t/strace.log', run: { exitCode: 0, durationMs: 5, timedOut: false } };
  assert.deepEqual(installOutcome(good), { ok: true, installResult: good });
  const bad = { ...good, error: 'npm exited with code 127' };
  assert.deepEqual(installOutcome(bad), { ok: false, reason: 'npm exited with code 127', installResult: bad });
  const noTrace = { ...good, trace: null };
  assert.deepEqual(installOutcome(noTrace), { ok: false, reason: 'no trace was recorded', installResult: noTrace });
  const slow = { ...good, run: { ...good.run, timedOut: true } };
  assert.deepEqual(installOutcome(slow), { ok: false, reason: 'the install timed out', installResult: slow });
});

test('renderVerdict shows UNKNOWN and the note explaining it', () => {
  const text = renderVerdict(judge(evidence(), FAILED));
  assert.match(text, /VERDICT: UNKNOWN/);
  assert.match(text, /note: .*did not complete cleanly/);
});
