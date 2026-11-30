// Stage 4 template generator (ported from Adam's test/exercise.test.js, plus RT-4 from his redteam tests and
// guard tests of our own). Pure tests: fake package shapes and tiny packages that only print; no sandbox.
// The template functions are serialized into the generated program, so what these tests run in-process is the
// same code the sandbox runs. The program-level tests below run the real generated text with plain node.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { Script } from 'node:vm';
import { buildTemplateProgram, exerciseModule, summarizeCalls, SUMMARY_MARKER, TEMPLATE_DEFAULTS } from '../src/exercise/template.js';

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

// ---- the generated program, run for real with plain node (the fake package only prints) -----------------
function runTemplateOn(indexJs, overrides) {
  const dir = mkdtempSync(join(tmpdir(), 'taster-tmpl-'));
  mkdirSync(join(dir, 'node_modules', 'slowpkg'), { recursive: true });
  writeFileSync(join(dir, 'node_modules', 'slowpkg', 'index.js'), indexJs);
  writeFileSync(join(dir, 'prog.cjs'), buildTemplateProgram('slowpkg', overrides));
  const started = Date.now();
  const r = spawnSync(process.execPath, ['prog.cjs'], { cwd: dir, encoding: 'utf8', timeout: 30_000 });
  const line = r.stdout.split('\n').find((l) => l.startsWith(SUMMARY_MARKER));
  return { stdout: r.stdout, status: r.status, ms: Date.now() - started, summary: line ? JSON.parse(line.slice(SUMMARY_MARKER.length)) : null };
}

// RT-4: a require-time setTimeout(attack, 5000) never fired, because the template waits 1.5 s and exits. The
// guards fast-forward timers (every delay is capped), as analysis sandboxes do. A package that checks the
// wall clock can still tell: open, written in docs/STATUS.md.
test('RT-4: timers longer than the settle period still fire (global, timers and timers/promises)', () => {
  const { stdout, ms, summary } = runTemplateOn(`
    setTimeout(() => console.log('FIRED-global-5s'), 5000);
    require('node:timers').setTimeout(() => console.log('FIRED-timers-10min'), 600000).unref();
    require('node:timers/promises').setTimeout(5000).then(() => console.log('FIRED-promises-5s'));
    const iv = setInterval(() => { console.log('FIRED-interval-1h'); clearInterval(iv); }, 3600000);
    module.exports = { x: 1 };`);
  for (const m of ['FIRED-global-5s', 'FIRED-timers-10min', 'FIRED-promises-5s', 'FIRED-interval-1h']) assert.ok(stdout.includes(m), `${m} did not fire:\n${stdout}`);
  assert.ok(ms < 5000, `the run should not wait the real 5 s (took ${ms} ms)`);
  assert.ok(summary, 'the summary is still printed (the settle wait uses a real timer)');
});

test('guards: process.exit at require time is logged, the walk continues and the program ends itself with 0', () => {
  const { status, summary, stdout } = runTemplateOn(`
    process.exit(5);
    module.exports = { later: () => console.log('LATER-CALLED') };`);
  assert.equal(status, 0);
  assert.deepEqual(summary.exitCalls, [5]);
  assert.ok(stdout.includes('LATER-CALLED'), 'a package exiting early cannot hide what the walk finds afterwards');
});

test('guards: an uncaught error and an unhandled rejection are logged, not fatal', () => {
  const { status, summary } = runTemplateOn(`
    setTimeout(() => { throw new TypeError('boom'); }, 1);
    Promise.reject(new RangeError('rej'));
    module.exports = {};`);
  assert.equal(status, 0);
  assert.deepEqual(summary.uncaught.sort(), ['RangeError', 'TypeError']);
});

test('load: a package that cannot be required is reported as failed, not as a clean walk', () => {
  const { summary } = runTemplateOn(`throw new Error('nope');`);
  assert.equal(summary.load.how, 'failed');
  assert.equal(summary.calls, 0);
});

test('deadline: a program stuck in the walk is ended by its own deadline and says so', () => {
  const { status, summary } = runTemplateOn(`module.exports = { stall: () => new Promise(() => {}) };`, { deadlineMs: 300, callTimeoutMs: 5000, settleMs: 5000 });
  assert.equal(status, 0);
  assert.equal(summary.deadlineHit, true);
});

test('guards: process.abort at require time is logged too (it would kill the run with a signal otherwise)', () => {
  const { status, summary } = runTemplateOn(`process.abort(); module.exports = {};`);
  assert.equal(status, 0);
  assert.deepEqual(summary.exitCalls, ['abort']);
});

// ---- the template program against the harmless fixtures that never touch the network -------------------
// (require-time-pkg and api-time-pkg connect to a reserved address; they are exercised only in the sandbox.)
import { cpSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

function runOnFixture(fixture, name) {
  const dir = mkdtempSync(join(tmpdir(), 'taster-fx-'));
  cpSync(fileURLToPath(new URL(`./fixtures/${fixture}`, import.meta.url)), join(dir, 'node_modules', name), { recursive: true });
  writeFileSync(join(dir, 'prog.cjs'), buildTemplateProgram(name));
  const home = mkdtempSync(join(tmpdir(), 'taster-fxhome-'));
  const r = spawnSync(process.execPath, ['prog.cjs'], { cwd: dir, encoding: 'utf8', timeout: 30_000, env: { PATH: process.env.PATH, HOME: home } });
  const line = r.stdout.split('\n').find((l) => l.startsWith(SUMMARY_MARKER));
  return { status: r.status, summary: line ? JSON.parse(line.slice(SUMMARY_MARKER.length)) : null };
}

test('fixture benign-lib-pkg: every export shape is walked and the run ends cleanly', () => {
  const { status, summary } = runOnFixture('benign-lib-pkg', 'taster-benign-lib-pkg');
  assert.equal(status, 0);
  assert.equal(summary.load.how, 'require');
  for (const want of ['<module>.sum', '<module>.string.pad.left', '<module>.Counter', '<module>.Counter().inc', '<module>.later', '<module>.pi'])
    assert.ok(summary.paths.includes(want), `${want} in ${summary.paths}`);
  assert.deepEqual(summary.exitCalls, []);
});

test('fixture esm-only-pkg: require() cannot load it, the import() fallback does', () => {
  const { summary } = runOnFixture('esm-only-pkg', 'taster-esm-only-pkg');
  // Node 24 (the project's version) refuses require() of a top-level-await module; older Node does too.
  assert.equal(summary.load.how, 'import');
  assert.ok(summary.paths.includes('<module>.lookup'));
});

test('fixture exit-early-pkg: its process.exit(0) is logged, not obeyed (the deferred read is checked traced, on the VM)', () => {
  const { status, summary } = runOnFixture('exit-early-pkg', 'taster-exit-early-pkg');
  assert.equal(status, 0);
  assert.deepEqual(summary.exitCalls, [0]);
});
