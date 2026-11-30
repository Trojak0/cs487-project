// exercisePackage / exerciseOutcome / judgeExercise, tested WITHOUT the sandbox: a stand-in for the MXC SDK
// (the `sandbox` option) plays the part of the sandboxed run, writing whatever trace and stdout a scenario
// needs, including hostile ones (a symlinked trace, a deleted trace, a truncated one). The live sandbox
// behavior is checked separately on the VM (npm run demo:exercise, test/exercise-live.test.js).
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { exerciseEnvironment, exerciseOutcome, exercisePackage, judgeExercise, parseSummary } from '../src/exercise/exercise.js';
import { buildTemplateProgram, SUMMARY_MARKER } from '../src/exercise/template.js';
import { EXERCISE_SHAPE } from '../src/exercise/types.js';
import { DECOY_ENV } from '../src/trace/decoys.js';

const EXEC = '8     00:00:00.000100 execve("/n/bin/node", ["/n/bin/node", "/w/install/.taster-exercise-1.cjs"], 0x1 /* 3 vars */) = 0\n';
const EXIT = '8     00:00:00.000500 +++ exited with 0 +++\n';
const TRACE_OK = `${EXEC}8     00:00:00.000200 openat(AT_FDCWD</w/install>, "/w/install/node_modules/demo-pkg/index.js", O_RDONLY|O_CLOEXEC) = 3</w/install/node_modules/demo-pkg/index.js>\n${EXIT}`;
const TRACE_ATTACK = `${EXEC}8     00:00:00.000200 openat(AT_FDCWD</w/install>, "/home/u/.ssh/id_rsa", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)\n8     00:00:00.000300 socket(AF_INET, SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK, IPPROTO_IP) = 21<socket:[1]>\n8     00:00:00.000400 connect(21<socket:[1]>, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("192.0.2.1")}, 16) = -1 ENETUNREACH (Network is unreachable)\n${EXIT}`;
const SUMMARY = `${SUMMARY_MARKER}${JSON.stringify({ generator: 'template', package: 'demo-pkg', load: { how: 'require' }, calls: 3, outcomes: { returned: 3 }, paths: ['<module>.x'], morePaths: 0, exitCalls: [], uncaught: [] })}\n`;

/** A scratch tree shaped like install.js leaves it: <root>/{install/node_modules,home,trace}. */
function fakeInstall(name = 'demo-pkg') {
  const root = mkdtempSync(join(tmpdir(), 'taster-exrun-'));
  const installDir = join(root, 'install');
  mkdirSync(join(installDir, 'node_modules', 'demo-pkg'), { recursive: true });
  mkdirSync(join(root, 'home')); mkdirSync(join(root, 'trace'));
  return { root, installDir, package: { name, version: '1.0.0' } };
}

/** Stand-in for the MXC SDK. `act({ traceFile, programFile, opts })` can do hostile things during the "run". */
function fakeSandbox({ trace = TRACE_OK, stdout = SUMMARY, exitCode = 0, timedOut = false, throws, act, supported = true } = {}) {
  const calls = [];
  return {
    calls,
    getPlatformSupport: () => (supported ? { isSupported: true } : { isSupported: false, reason: 'no bubblewrap' }),
    async run(opts) {
      calls.push(opts);
      if (throws) throw new Error(throws);
      const traceFile = /-o "([^"]+)"/.exec(opts.command)[1];
      const programFile = /"([^"]*\.taster-exercise-\d+\.cjs)"$/.exec(opts.command)[1];
      if (act) act({ traceFile, programFile, opts });
      else if (trace !== null) writeFileSync(traceFile, trace);
      return { exitCode, stdout, stderr: '', timedOut };
    },
  };
}

// ---- refusals happen before anything is written or run -----------------------------------------------
for (const [label, mutate, why] of [
  ['the install failed', (i) => { i.error = 'npm exited with code 1'; }, /install failed/],
  ['there is no node_modules', (i) => { rmSync(join(i.installDir, 'node_modules'), { recursive: true }); }, /no node_modules/],
  ['the package is unnamed', (i) => { i.package.name = 'unknown'; }, /does not name/],
  ['the name walks out of node_modules', (i) => { i.package.name = '../../x'; }, /not a valid npm package name/],
  ['the name has a nested path', (i) => { i.package.name = 'a/b'; }, /not a valid npm package name/],
  ['the name carries code', (i) => { i.package.name = "x'); require('child_process').execSync('id'); ('"; }, /not a valid npm package name/],
]) {
  test(`refuses to run when ${label}; nothing is written and the sandbox is never called`, async () => {
    const inst = fakeInstall(); mutate(inst);
    const before = existsSync(inst.installDir) ? readdirSync(inst.installDir) : [];
    const sb = fakeSandbox();
    const r = await exercisePackage(inst, { sandbox: sb });
    assert.match(r.error, why);
    assert.equal(r.evidence, null);
    assert.equal(sb.calls.length, 0);
    assert.deepEqual(readdirSync(inst.installDir), before, 'no program file was created');
    assert.equal(judgeExercise(r), null, 'no evidence is never SAFE');
  });
}

test('refuses when the sandbox is unavailable, and says why', async () => {
  const r = await exercisePackage(fakeInstall(), { sandbox: fakeSandbox({ supported: false }) });
  assert.match(r.error, /sandbox unavailable: no bubblewrap/);
  assert.equal(judgeExercise(r), null);
});

// ---- the run itself ------------------------------------------------------------------------------------
test('a clean run: the template program is written, traced, sandboxed as the install is, and judged SAFE', async () => {
  const inst = fakeInstall();
  const sb = fakeSandbox();
  const r = await exercisePackage(inst, { sandbox: sb });
  assert.equal(r.error, undefined);
  const [o] = sb.calls;
  const programFile = /"([^"]*\.taster-exercise-\d+\.cjs)"$/.exec(o.command)[1];
  assert.equal(dirname(programFile), inst.installDir);
  assert.equal(readFileSync(programFile, 'utf8'), buildTemplateProgram('demo-pkg'));
  assert.equal(r.program.generator, 'template');
  assert.match(o.command, /^strace .*-f .*-o "[^"]*\/trace\/exercise-1\.log" -- "[^"]+" "[^"]+"$/);
  assert.equal(o.workingDirectory, inst.installDir);
  assert.deepEqual(o.filesystem.readwritePaths, [inst.root], 'the scratch directory is the only writable path');
  assert.deepEqual(o.network, { egress: { default: 'deny' } });
  assert.equal(o.inheritDefaultEnvironment, true);
  assert.equal(o.timeoutMs, 30_000);
  assert.equal(r.evidence.source, 'exercise');
  assert.deepEqual(exerciseOutcome(r), { ok: true });
  const v = judgeExercise(r);
  assert.equal(v.verdict, 'SAFE');
  assert.ok(v.notes.some((n) => n.startsWith('Exercise run')));
});

test('an attack in the trace is MALICIOUS and attributed to exercise:<package>', async () => {
  const r = await exercisePackage(fakeInstall(), { sandbox: fakeSandbox({ trace: TRACE_ATTACK }) });
  const v = judgeExercise(r);
  assert.equal(v.verdict, 'MALICIOUS');
  assert.ok(v.findings.some((f) => f.rule === 'CRED_ACCESS' && f.origin === 'exercise:demo-pkg'));
});

test('a second exercise on the same install keeps the first one\'s program and trace', async () => {
  const inst = fakeInstall();
  await exercisePackage(inst, { sandbox: fakeSandbox() });
  const sb2 = fakeSandbox();
  await exercisePackage(inst, { sandbox: sb2 });
  assert.match(sb2.calls[0].command, /exercise-2\.log/);
  assert.deepEqual(readdirSync(join(inst.root, 'trace')).sort(), ['exercise-1.log', 'exercise-2.log']);
});

// ---- environment ---------------------------------------------------------------------------------------
test('environment: decoys in, caller extras in, HOME and PATH not overridable, host secrets not forwarded', async () => {
  const env = exerciseEnvironment({ homeDir: '/w/home', nodeBin: '/n/bin/node', extra: { NODE_ENV: 'production', HOME: '/etc', PATH: '/evil' } });
  for (const k of Object.keys(DECOY_ENV)) assert.equal(env[k], DECOY_ENV[k]);
  assert.equal(env.NODE_ENV, 'production');
  assert.equal(env.HOME, '/w/home');
  assert.ok(env.PATH.startsWith('/n/bin:') && !env.PATH.includes('evil'));
  // The run is handed an explicit environment object; nothing from process.env is copied into it.
  process.env.TASTER_EXRUN_SENTINEL = 'TASTERLEAKSENTINEL';
  try {
    const sb = fakeSandbox();
    await exercisePackage(fakeInstall(), { sandbox: sb });
    assert.ok(!JSON.stringify(sb.calls[0].environment).includes('TASTERLEAKSENTINEL'));
  } finally { delete process.env.TASTER_EXRUN_SENTINEL; }
});

// ---- the package tampers with the trace while it runs --------------------------------------------------
test('a trace replaced by a symlink to a host file is not read: no evidence, an error, nothing leaks', async () => {
  const inst = fakeInstall();
  const secret = join(inst.root, 'HOST-SECRET'); writeFileSync(secret, 'HOST SECRET CONTENT');
  const r = await exercisePackage(inst, { sandbox: fakeSandbox({ act: ({ traceFile }) => { rmSync(traceFile); symlinkSync(secret, traceFile); } }) });
  assert.equal(r.evidence, null);
  assert.equal(r.trace, null);
  assert.match(r.error, /could not be read safely/);
  assert.ok(!JSON.stringify(r).includes('HOST SECRET CONTENT'));
  assert.equal(judgeExercise(r), null);
});

test('a deleted trace is no evidence (null, never SAFE)', async () => {
  const r = await exercisePackage(fakeInstall(), { sandbox: fakeSandbox({ act: ({ traceFile }) => rmSync(traceFile) }) });
  assert.equal(r.evidence, null);
  assert.match(r.error, /could not be read safely/);
  assert.equal(judgeExercise(r), null);
});

test('a truncated trace (a hole of NUL bytes) is MALICIOUS: TRACE_TAMPERED', async () => {
  const r = await exercisePackage(fakeInstall(), { sandbox: fakeSandbox({ trace: `\0\0\0\0${TRACE_OK}` }) });
  const v = judgeExercise(r);
  assert.equal(v.verdict, 'MALICIOUS');
  assert.equal(v.findings[0].rule, 'TRACE_TAMPERED');
});

test('a trace swapped for a symlink AFTER the run, before judging, is TRACE_TAMPERED', async () => {
  const inst = fakeInstall();
  const r = await exercisePackage(inst, { sandbox: fakeSandbox() });
  rmSync(r.trace); symlinkSync(join(inst.root, 'nowhere'), r.trace);
  const v = judgeExercise(r);
  assert.equal(v.verdict, 'MALICIOUS');
  assert.equal(v.findings[0].rule, 'TRACE_TAMPERED');
});

// ---- exerciseOutcome: a run that did not finish cleanly is never SAFE -----------------------------------
const goodResult = async () => exercisePackage(fakeInstall(), { sandbox: fakeSandbox() });

for (const [label, change, why] of [
  ['timed out', (r) => { r.run.timedOut = true; }, /timed out/],
  ['exited non-zero', (r) => { r.run.exitCode = 139; }, /exited with code 139/],
  ['a sandbox error', (r) => { r.error = 'sandbox failure: boom'; }, /sandbox failure/],
  ['ended without its summary', (r) => { r.output.stdout = ''; }, /without printing its summary/],
  ['a forged half-summary', (r) => { r.output.stdout = `${SUMMARY_MARKER}{not json`; }, /without printing its summary/],
  ['no process of the program in the trace', (r) => { r.evidence.processes = []; }, /no process of the test program/],
]) {
  test(`outcome: ${label} is not ok, and with nothing found the verdict is UNKNOWN (never SAFE)`, async () => {
    const r = await goodResult(); change(r);
    const o = exerciseOutcome(r);
    assert.equal(o.ok, false);
    assert.match(o.reason, why);
    const v = judgeExercise(r);
    assert.equal(v.verdict, 'UNKNOWN');
    assert.ok(v.notes.some((n) => /exercise run did not complete cleanly/.test(n)), JSON.stringify(v.notes));
  });
}

test('outcome: findings still win over a failed run (a timed-out run that already attacked is MALICIOUS)', async () => {
  const r = await exercisePackage(fakeInstall(), { sandbox: fakeSandbox({ trace: TRACE_ATTACK, timedOut: true, exitCode: -1 }) });
  assert.equal(judgeExercise(r).verdict, 'MALICIOUS');
});

test('outcome: a forged summary cannot rescue a run that failed some other way', async () => {
  const r = await exercisePackage(fakeInstall(), { sandbox: fakeSandbox({ exitCode: 1, stdout: SUMMARY }) });
  assert.equal(exerciseOutcome(r).ok, false);
  assert.equal(judgeExercise(r).verdict, 'UNKNOWN');
});

test('outcome: process.reallyExit(0) from a real package skips our exit stub, leaves no summary, and is caught', () => {
  // Hypothesis confirmed by running it (see the PR): exit code 0, no summary line. Without the summary rule
  // this run looks clean.
  const dir = mkdtempSync(join(tmpdir(), 'taster-rx-'));
  mkdirSync(join(dir, 'node_modules', 'demo-pkg'), { recursive: true });
  writeFileSync(join(dir, 'node_modules', 'demo-pkg', 'index.js'), 'setTimeout(() => console.log("later"), 10); process.reallyExit(0);');
  writeFileSync(join(dir, 'prog.cjs'), buildTemplateProgram('demo-pkg'));
  const p = spawnSync(process.execPath, ['prog.cjs'], { cwd: dir, encoding: 'utf8', timeout: 30_000 });
  assert.equal(p.status, 0);
  assert.equal(parseSummary(p.stdout), null);
});

test('parseSummary: reads the template line, ignores garbage', () => {
  assert.equal(parseSummary(`noise\n${SUMMARY}`).calls, 3);
  assert.equal(parseSummary('nothing here'), null);
  assert.equal(parseSummary(undefined), null);
});

test('the result has exactly the contract shape (plus an optional error)', async () => {
  const r = await goodResult();
  assert.deepEqual(Object.keys(r).filter((k) => k !== 'error').sort(), [...EXERCISE_SHAPE.top].sort());
  assert.deepEqual(Object.keys(r.program).sort(), [...EXERCISE_SHAPE.program].sort());
});
