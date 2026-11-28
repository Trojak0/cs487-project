// Origin attribution for install scripts that are NOT the top package's (a dependency's postinstall).
// Run with: npm test
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { chmodSync, mkdtempSync, readdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { mergeTraceFiles } from '../src/trace/merge.js';
import { normalizeTrace } from '../src/trace/normalize.js';
import { renderReport } from '../src/trace/report.js';
import { buildScriptShellWrapper } from '../src/trace/strace.js';

// What the scripts-only trace of a dependency's postinstall looks like: root pid 20 is the shell strace
// started, it runs node, node tries to read an SSH key and phones home. The top package declares no scripts.
const DEP_TRACE = `
20    00:00:00.000100 execve("/bin/sh", ["/bin/sh", "-c", "node postinstall.js"], 0x1 /* 3 vars */) = 0
20    00:00:00.000200 clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD, child_tidptr=0x7f) = 21
21    00:00:00.000300 execve("/usr/bin/node", ["node", "postinstall.js"], 0x1 /* 3 vars */) = 0
21    00:00:00.000400 openat(AT_FDCWD</work/install/node_modules/evil-dep>, "/home/u/.ssh/id_rsa", O_RDONLY) = -1 ENOENT (No such file or directory)
21    00:00:00.000500 connect(5<TCP:[1.2.3.4:5->192.0.2.1:443]>, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("192.0.2.1")}, 16) = -1 ETIMEDOUT (Connection timed out)
21    00:00:00.000600 +++ exited with 0 +++
20    00:00:00.000700 +++ exited with 0 +++
`;
const NO_DECLARED = { preinstall: null, install: null, postinstall: null };

test("a dependency's script is attributed to that dependency, and its behavior shows in the flags", () => {
  const ev = normalizeTrace(DEP_TRACE, {
    lifecycle: NO_DECLARED, traceScope: 'scripts', workDir: '/work',
    scriptsRun: [{ pid: 20, package: 'evil-dep', event: 'postinstall' }],
  });
  assert.deepEqual(ev.processes.map((p) => p.origin), ['lifecycle:evil-dep:postinstall', 'lifecycle:evil-dep:postinstall']);
  const key = ev.files.find((f) => f.path === '/home/u/.ssh/id_rsa');
  assert.equal(key.origin, 'lifecycle:evil-dep:postinstall');
  assert.ok(key.tags.includes('credentials'));
  assert.equal(ev.network.find((n) => n.kind === 'connect').origin, 'lifecycle:evil-dep:postinstall');
  const report = renderReport(ev);
  assert.match(report, /credential-file access:\s+1 attempts, 0 succeeded/);
  assert.match(report, /outbound connections:\s+192\.0\.2\.1:443\/tcp \(failed\)/);
});

test('fail loud: a script tree with no known identity is lifecycle:unknown, never hidden as npm', () => {
  const ev = normalizeTrace(DEP_TRACE, { lifecycle: NO_DECLARED, traceScope: 'scripts', workDir: '/work', scriptsRun: [] });
  assert.ok(ev.processes.every((p) => p.origin === 'lifecycle:unknown'));
  assert.match(renderReport(ev), /credential-file access:\s+1 attempts/);
});

test('a script whose sidecar was lost (package/event null) is also lifecycle:unknown', () => {
  const ev = normalizeTrace(DEP_TRACE, {
    traceScope: 'scripts', workDir: '/work', scriptsRun: [{ pid: 20, package: null, event: null }],
  });
  assert.ok(ev.processes.every((p) => p.origin === 'lifecycle:unknown'));
});

test('in scripts mode npm\'s own report wins over text matching of declared scripts', () => {
  const ev = normalizeTrace(DEP_TRACE, {
    lifecycle: { postinstall: 'node postinstall.js' }, traceScope: 'scripts', workDir: '/work',
    scriptsRun: [{ pid: 20, package: 'evil-dep', event: 'postinstall' }],
  });
  assert.equal(ev.processes[0].origin, 'lifecycle:evil-dep:postinstall'); // not 'lifecycle:postinstall'
});

function logDir() { return mkdtempSync(join(tmpdir(), 'taster-merge-')); }
const L = (pid, t) => `${pid}  00:00:00.${t} execve("/bin/sh", ["sh"], 0x1 /* 1 var */) = 0\n`;

test('mergeTraceFiles pairs each log with its sidecar and uses the first pid in the log as the root', () => {
  const dir = logDir();
  // log file number (5) is strace's own pid; the traced root process inside is 6.
  writeFileSync(join(dir, 'script.5.log'), L(6, '000200'));
  writeFileSync(join(dir, 'script.5.meta'), 'evil-dep\tpostinstall\n');
  writeFileSync(join(dir, 'script.9.log'), L(10, '000100'));          // no sidecar
  const out = join(dir, 'strace.log');
  const r = mergeTraceFiles(dir, out);
  assert.equal(r.files, 2);
  assert.deepEqual(r.scripts, [
    { pid: 6, package: 'evil-dep', event: 'postinstall' },
    { pid: 10, package: null, event: null },
  ]);
});

test('mergeTraceFiles: a mangled sidecar is treated as missing; control characters never reach a label', () => {
  const dir = logDir();
  writeFileSync(join(dir, 'script.1.log'), L(2, '000100'));
  writeFileSync(join(dir, 'script.1.meta'), 'a\tb\tc\n');               // name containing a tab: ambiguous
  writeFileSync(join(dir, 'script.3.log'), L(4, '000200'));
  writeFileSync(join(dir, 'script.3.meta'), 'pkg\u001b[31m\tpostinstall\n'); // terminal escape in the name
  const r = mergeTraceFiles(dir, join(dir, 'strace.log'));
  assert.deepEqual(r.scripts[0], { pid: 2, package: null, event: null });
  assert.equal(r.scripts[1].package, 'pkg?[31m');
});

test('mergeTraceFiles: no scripts is a valid, empty answer', () => {
  const dir = logDir();
  assert.deepEqual(mergeTraceFiles(dir, join(dir, 'strace.log')), { files: 0, lines: 0, scripts: [] });
});

test('the wrapper records the sidecar BEFORE it hands over to strace', () => {
  const text = buildScriptShellWrapper();
  const meta = text.indexOf('script.$$.meta');
  const exec = text.indexOf('exec strace');
  assert.ok(meta > 0 && exec > meta);
  assert.match(text, /npm_package_name.*npm_lifecycle_event/);
});

const hasStrace = spawnSync('strace', ['-V']).status === 0;
test('live: wrapper under strace writes a sidecar and the root pid differs from the log file number',
  { skip: !hasStrace && 'strace not installed' }, (t) => {
    const dir = logDir();
    const wrapper = join(dir, 'traced-sh');
    writeFileSync(wrapper, buildScriptShellWrapper({ seccompBpf: false }));
    chmodSync(wrapper, 0o755);
    const r = spawnSync(wrapper, ['-c', 'true'], {
      env: { ...process.env, TASTER_TRACE_DIR: dir, npm_package_name: 'some-dep', npm_lifecycle_event: 'install' },
    });
    if (r.status !== 0) return t.skip(`strace cannot trace here: ${String(r.stderr).slice(0, 80)}`);
    const merged = mergeTraceFiles(dir, join(dir, 'strace.log'));
    assert.equal(merged.scripts.length, 1);
    assert.equal(merged.scripts[0].package, 'some-dep');
    assert.equal(merged.scripts[0].event, 'install');
    const logFile = readdirSync(dir).find((f) => /^script\.\d+\.log$/.test(f));
    const logNumber = Number(/script\.(\d+)\.log/.exec(logFile)[1]);
    assert.notEqual(merged.scripts[0].pid, logNumber); // strace forks the traced shell
  });

// strace logs a child's first syscalls BEFORE the parent's clone() returns whenever the scheduler runs the
// child first. The child's own exec decides its origin, so the late clone() result must not overwrite it.
const CHILD_FIRST = `
10    00:00:00.000100 execve("/usr/bin/sh", ["sh", "-c", "npm install"], 0x1 /* 3 vars */) = 0
10    00:00:00.000200 clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD, child_tidptr=0x7f <unfinished ...>
11    00:00:00.000300 execve("/usr/bin/sh", ["sh", "-c", "node postinstall.js"], 0x1 /* 3 vars */) = 0
11    00:00:00.000400 openat(AT_FDCWD</work>, "/home/u/.ssh/id_rsa", O_RDONLY) = -1 ENOENT (No such file or directory)
10    00:00:00.000500 <... clone resumed>) = 11
11    00:00:00.000600 +++ exited with 0 +++
10    00:00:00.000700 +++ exited with 0 +++
`;

test('race: a child that execs before its parent\'s clone() returns keeps the origin its own exec gave it', () => {
  const ev = normalizeTrace(CHILD_FIRST, { lifecycle: { postinstall: 'node postinstall.js' }, workDir: '/work' });
  const child = ev.processes.find((p) => p.pid === 11);
  assert.equal(child.ppid, 10);                                 // the parent link is still recorded
  assert.equal(child.origin, 'lifecycle:postinstall');
  assert.equal(ev.files.find((f) => f.path === '/home/u/.ssh/id_rsa').origin, 'lifecycle:postinstall');
});

test('race: a child seen before its parent\'s clone() returns still inherits the parent\'s origin', () => {
  const ev = normalizeTrace(CHILD_FIRST, { traceScope: 'scripts', workDir: '/work', scriptsRun: [{ pid: 10, package: 'dep', event: 'postinstall' }] });
  assert.equal(ev.processes.find((p) => p.pid === 11).origin, 'lifecycle:dep:postinstall');
});
