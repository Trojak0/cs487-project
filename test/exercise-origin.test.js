// Stage 4a: how an exercise trace (the generated test program with the package loaded in it) is labeled,
// judged and reported. Pure: no sandbox, no model. Ported from Adam's test/exercise.test.js (origins section)
// with two changes: judge() takes the run outcome (ours requires it), and forgetting to name the exercise
// origin fails loud instead of failing open.
import assert from 'node:assert/strict';
import test from 'node:test';
import { normalizeTrace } from '../src/trace/normalize.js';
import { renderReport } from '../src/trace/report.js';
import { judge } from '../src/verdict/verdict.js';

// One node process (the exercise program, package loaded in it) reads a credential and connects out.
const EXERCISE_TRACE = `
8     00:00:00.000100 execve("/n/bin/node", ["/n/bin/node", "/w/install/.taster-exercise-1.cjs"], 0x1 /* 3 vars */) = 0
8     00:00:00.000200 openat(AT_FDCWD</w/install>, "/w/home/.ssh/id_rsa", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
8     00:00:00.000300 socket(AF_INET, SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK, IPPROTO_IP) = 21<socket:[1]>
8     00:00:00.000400 connect(21<socket:[1]>, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("192.0.2.1")}, 16) = -1 ENETUNREACH (Network is unreachable)
8     00:00:00.000500 +++ exited with 0 +++
`;
const exerciseCtx = { traceScope: 'all', source: 'exercise', workDir: '/w', installDir: '/w/install', nodePrefix: '/n' };
const OK = { ok: true };

test('origin: an exercise trace named with defaultOrigin is attributed to exercise:<package> and judged MALICIOUS', () => {
  const ev = normalizeTrace(EXERCISE_TRACE, { ...exerciseCtx, defaultOrigin: 'exercise:evil' });
  assert.equal(ev.source, 'exercise');
  assert.deepEqual([...new Set([...ev.processes, ...ev.files, ...ev.network].map((x) => x.origin))], ['exercise:evil']);
  const v = judge(ev, OK);
  assert.equal(v.verdict, 'MALICIOUS');
  assert.ok(v.findings.some((f) => f.rule === 'CRED_ACCESS' && f.origin === 'exercise:evil'));
  assert.ok(v.findings.some((f) => f.rule === 'EXFIL_PATTERN'));
});

test('origin: forgetting defaultOrigin on an exercise trace fails loud (exercise:unknown, judged), not open (npm, SAFE)', () => {
  const ev = normalizeTrace(EXERCISE_TRACE, exerciseCtx);
  assert.ok(ev.processes.every((p) => p.origin === 'exercise:unknown'), JSON.stringify(ev.processes.map((p) => p.origin)));
  assert.equal(judge(ev, OK).verdict, 'MALICIOUS');
});

test('origin: an install trace of scope "all" still labels unclaimed processes npm, and npm baseline is still ignored', () => {
  const npmOnly = normalizeTrace(EXERCISE_TRACE, { traceScope: 'all', source: 'install', workDir: '/w' });
  assert.ok(npmOnly.processes.every((p) => p.origin === 'npm'));
  assert.equal(judge(npmOnly, OK).verdict, 'SAFE');
});

test('origin: script traces are unchanged (lifecycle still judged, no exercise note)', () => {
  const script = normalizeTrace(EXERCISE_TRACE, { traceScope: 'scripts', source: 'install', workDir: '/w', scriptsRun: [{ pid: 8, package: 'p', event: 'postinstall' }] });
  assert.equal(judge(script, OK).verdict, 'MALICIOUS');
  assert.ok(judge(script, OK).notes.every((n) => !n.startsWith('Exercise run')));
});

test('origin: an install trace can never carry an exercise origin (a hostile package name stays under lifecycle:)', () => {
  const script = normalizeTrace(EXERCISE_TRACE, { traceScope: 'scripts', source: 'install', workDir: '/w', scriptsRun: [{ pid: 8, package: 'exercise:evil', event: 'postinstall' }] });
  assert.ok(script.processes.every((p) => p.origin.startsWith('lifecycle:')), JSON.stringify(script.processes.map((p) => p.origin)));
});

test('origin: an exercise verdict explains itself and does not claim "no install scripts ran"', () => {
  const v = judge(normalizeTrace(EXERCISE_TRACE, { ...exerciseCtx, defaultOrigin: 'exercise:evil' }), OK);
  assert.ok(v.notes.some((n) => n.startsWith('Exercise run')));
  assert.ok(!v.notes.some((n) => /install scripts ran|scope: all/.test(n)), JSON.stringify(v.notes));
});

test('origin: an exercise trace with no program process says the program did not run, and is UNKNOWN when the outcome is not ok', () => {
  const ev = normalizeTrace('', { ...exerciseCtx, defaultOrigin: 'exercise:p' });
  const v = judge(ev, { ok: false, reason: 'the exercise program never started' });
  assert.equal(v.verdict, 'UNKNOWN');
  assert.ok(v.notes.some((n) => n.includes('did not run')), JSON.stringify(v.notes));
  assert.ok(v.notes.some((n) => n.startsWith('The exercise run did not complete cleanly (the exercise program never started)')), JSON.stringify(v.notes));
  assert.ok(!v.notes.some((n) => /install scripts ran|The install did not/.test(n)), JSON.stringify(v.notes));
});

test('report: an exercise report counts the package activity instead of calling it npm baseline', () => {
  const text = renderReport(normalizeTrace(EXERCISE_TRACE, { ...exerciseCtx, defaultOrigin: 'exercise:evil' }));
  assert.match(text, /Flags \(exercise behavior\)/);
  assert.match(text, /credential-file access:\s+1 attempts/);
  assert.match(text, /outbound connections:\s+192\.0\.2\.1:443/);
  assert.doesNotMatch(text, /npm's own/);
  // the root process is the test program itself; "spawned" counts only what it started (nothing here)
  assert.match(text, /processes spawned:\s+0\b/);
});
