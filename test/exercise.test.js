// Stage 4: the exercise run (test program generation + traced run in the sandbox).
// Pure tests first (origins, template, static filter, LLM path with a fake client), then live sandbox tests
// that skip themselves without strace. No test here calls the live API: every LLM test injects a fake client.
// Run with: npm test
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import test from 'node:test';
import { normalizeTrace } from '../src/trace/normalize.js';
import { renderReport } from '../src/trace/report.js';
import { judge } from '../src/verdict/verdict.js';

// ---- origins: why the exercise run passes defaultOrigin -----------------------------------------
// One node process (the exercise program, package loaded in it) reads a credential and connects out.
const EXERCISE_TRACE = `
8     00:00:00.000100 execve("/n/bin/node", ["/n/bin/node", "/w/install/.taster-exercise-1.cjs"], 0x1 /* 3 vars */) = 0
8     00:00:00.000200 openat(AT_FDCWD</w/install>, "/w/home/.ssh/id_rsa", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
8     00:00:00.000300 socket(AF_INET, SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK, IPPROTO_IP) = 21<socket:[1]>
8     00:00:00.000400 connect(21<socket:[1]>, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("192.0.2.1")}, 16) = -1 ENETUNREACH (Network is unreachable)
8     00:00:00.000500 +++ exited with 0 +++
`;
const exerciseCtx = { traceScope: 'all', source: 'exercise', workDir: '/w', installDir: '/w/install', nodePrefix: '/n' };

test('origin: an exercise trace normalized with defaultOrigin is attributed to exercise:<package> and judged MALICIOUS', () => {
  const ev = normalizeTrace(EXERCISE_TRACE, { ...exerciseCtx, defaultOrigin: 'exercise:evil' });
  assert.equal(ev.source, 'exercise');
  assert.deepEqual([...new Set([...ev.processes, ...ev.files, ...ev.network].map((x) => x.origin))], ['exercise:evil']);
  const v = judge(ev);
  assert.equal(v.verdict, 'MALICIOUS');
  assert.ok(v.findings.some((f) => f.rule === 'CRED_ACCESS' && f.origin === 'exercise:evil'));
  assert.ok(v.findings.some((f) => f.rule === 'EXFIL_PATTERN'));
});

test('origin: without defaultOrigin a traceScope "all" trace is labelled npm and the same attack is invisible (the reason for the option)', () => {
  const ev = normalizeTrace(EXERCISE_TRACE, exerciseCtx);
  assert.ok(ev.processes.every((p) => p.origin === 'npm'));
  assert.equal(judge(ev).verdict, 'SAFE');
});

test('origin: install traces are unchanged (npm baseline still ignored, lifecycle still judged)', () => {
  const npmOnly = normalizeTrace(EXERCISE_TRACE, { traceScope: 'all', source: 'install', workDir: '/w' });
  assert.equal(judge(npmOnly).verdict, 'SAFE');
  const script = normalizeTrace(EXERCISE_TRACE, { traceScope: 'scripts', source: 'install', workDir: '/w', scriptsRun: [{ pid: 8, package: 'p', event: 'postinstall' }] });
  assert.equal(judge(script).verdict, 'MALICIOUS');
  assert.ok(judge(script).notes.every((n) => !n.startsWith('Exercise run')));
});

test('origin: an exercise verdict explains itself and does not claim "no install scripts ran"', () => {
  const v = judge(normalizeTrace(EXERCISE_TRACE, { ...exerciseCtx, defaultOrigin: 'exercise:evil' }));
  assert.ok(v.notes.some((n) => n.startsWith('Exercise run')));
  assert.ok(!v.notes.some((n) => /install scripts ran|scope: all/.test(n)), JSON.stringify(v.notes));
});

test('report: an exercise report counts the package activity instead of calling it npm baseline', () => {
  const text = renderReport(normalizeTrace(EXERCISE_TRACE, { ...exerciseCtx, defaultOrigin: 'exercise:evil' }));
  assert.match(text, /Flags \(exercise behavior\)/);
  assert.match(text, /credential-file access:\s+1 attempts/);
  assert.match(text, /outbound connections:\s+192\.0\.2\.1:443/);
  assert.doesNotMatch(text, /npm's own/);
});
