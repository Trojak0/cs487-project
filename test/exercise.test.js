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

// ---- template generator (pure: fake export shapes, our own harmless objects) ---------------------
import { Script } from 'node:vm';
import { buildTemplateProgram, exerciseModule, summarizeCalls, TEMPLATE_DEFAULTS } from '../src/exercise/template.js';

const fast = { ...TEMPLATE_DEFAULTS, callTimeoutMs: 50 };
const pathsOf = (calls) => new Set(calls.map((c) => c.path));

test('template: calls plain functions, nested namespaces, class methods, getters and factory results', async () => {
  const hits = [];
  class Store { constructor() { hits.push('new'); } save() { hits.push('save'); } get size() { hits.push('size'); return 0; } }
  const mod = {
    add: (a, b) => a + b,
    ns: { inner: { fn: () => hits.push('inner') } },
    Store,
    get lazy() { hits.push('lazy'); return 1; },
    createClient: () => ({ sync: () => hits.push('sync') }),
  };
  const calls = await exerciseModule(mod, fast);
  const p = pathsOf(calls);
  for (const want of ['<module>.add', '<module>.ns.inner.fn', '<module>.Store', '<module>.Store().save', '<module>.Store().size', '<module>.lazy', '<module>.createClient().sync']) {
    assert.ok(p.has(want), `expected ${want} in ${[...p].join(', ')}`);
  }
  for (const want of ['new', 'save', 'size', 'lazy', 'inner', 'sync']) assert.ok(hits.includes(want), want);
  assert.ok(calls.some((c) => c.path === '<module>.Store' && c.kind === 'construct'));
});

test('template: throws and hangs are contained; a hung function is not retried with every argument set', async () => {
  let hangCalls = 0;
  const mod = { boom() { throw new Error('nope'); }, hang() { hangCalls++; return new Promise(() => {}); }, after: () => 1 };
  const started = Date.now();
  const calls = await exerciseModule(mod, fast);
  assert.ok(Date.now() - started < 1000, 'a never-settling promise is raced against the timer');
  assert.equal(hangCalls, 1);
  assert.ok(calls.some((c) => c.path === '<module>.hang' && c.outcome === 'timeout'));
  assert.ok(calls.filter((c) => c.path === '<module>.boom').every((c) => c.outcome === 'threw'));
  assert.ok(calls.some((c) => c.path === '<module>.after'), 'the walk continues after a throw and a hang');
});

test('template: depth limit, cycles and the call budget bound the walk', async () => {
  const deep = { a: { b: { c: { tooDeep: () => 1 }, fn: () => 1 } } };
  const p = pathsOf(await exerciseModule(deep, fast));
  assert.ok(p.has('<module>.a.b.fn'), 'a function at depth 3 is still called');
  assert.ok(!p.has('<module>.a.b.c.tooDeep'), 'an object at depth 3 is not opened');

  const cyc = { f: () => 1 };
  cyc.self = cyc;
  cyc.ns = { back: cyc };
  assert.equal((await exerciseModule(cyc, fast)).filter((c) => c.path.endsWith('.f')).length, fast.argKinds.length);

  const wide = Object.fromEntries(Array.from({ length: 100 }, (_, i) => [`f${i}`, () => i]));
  assert.equal((await exerciseModule(wide, { ...fast, maxCalls: 25 })).length, 25);
});

test('template: never passes host paths; every argument comes from the fixed benign set', async () => {
  const seen = [];
  await exerciseModule({ capture: (...args) => seen.push(args) }, fast);
  const flat = JSON.stringify(seen, (k, v) => (typeof v === 'function' ? 'fn' : v));
  assert.doesNotMatch(flat, /\/(home|etc|root|tmp)|~|\.ssh/);
  assert.equal(seen.length, fast.argKinds.length);
});

test('template: a module that is itself a function (module.exports = fn) is called', async () => {
  let n = 0;
  await exerciseModule(() => { n++; }, fast);
  assert.equal(n, fast.argKinds.length);
});

test('template: the program is deterministic, valid CommonJS, and embeds a hostile name only as a literal', () => {
  const evil = "x'); require('child_process').execSync('id'); ('\n \x1b";
  const src = buildTemplateProgram(evil);
  assert.equal(src, buildTemplateProgram(evil));
  new Script(`(function (exports, require, module, __filename, __dirname) {${src}\n})`); // compiles, never runs
  const line = /\nconst TASTER = ([^\n]*);\n/.exec(src);
  assert.equal(JSON.parse(line[1]).name, evil);
  assert.ok(!src.replace(line[0], '').includes('child_process'), 'the name appears only inside the JSON literal');
  assert.ok(!src.includes(' '), 'line separators are escaped');
});

test('template: summary counts outcomes and caps the path list', () => {
  const calls = Array.from({ length: 70 }, (_, i) => ({ path: `p${i}`, outcome: i % 2 ? 'returned' : 'threw' }));
  const s = summarizeCalls(calls);
  assert.deepEqual(s.outcomes, { returned: 35, threw: 35 });
  assert.equal(s.paths.length, 60);
  assert.equal(s.morePaths, 10);
});
