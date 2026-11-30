// checkProject(): the whole pipeline over one project, with a stand-in install (a scratch tree and a trace
// text I write), a stand-in sandbox for the exercise runs and a fake model. No real sandbox, no network.
// The live runs (real sandbox, real npm) are in commit 6; here the wiring is what is tested: who gets which
// stage, what reaches compare, what a failure of one stage does to the outcome.
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test, { after } from 'node:test';
import { checkProject } from '../src/pipeline/pipeline.js';
import { SUMMARY_MARKER } from '../src/exercise/template.js';

process.env.ANTHROPIC_API_KEY = 'sk-ant-TASTERSENTINEL';
process.env.ANTHROPIC_BASE_URL = 'http://127.0.0.1:9';
delete process.env.TASTER_NO_LLM;
const scratch = mkdtempSync(join(tmpdir(), 'taster-check-'));
after(() => rmSync(scratch, { recursive: true, force: true }));
let n = 0;

// ---- traces: the exercise program is pid 8, the install script of the hostile fixture is pid 20 ----
const EXEC = '8     00:00:00.000100 execve("/n/bin/node", ["/n/bin/node", "/w/install/.taster-exercise-1.cjs"], 0x1 /* 3 vars */) = 0\n';
const EXIT = '8     00:00:00.000500 +++ exited with 0 +++\n';
const TRACE_OK = `${EXEC}8     00:00:00.000200 openat(AT_FDCWD</w/install>, "/w/install/node_modules/demo-pkg/index.js", O_RDONLY|O_CLOEXEC) = 3</w/install/node_modules/demo-pkg/index.js>\n${EXIT}`;
const ATTACK = (pid) => `${pid}    00:00:00.000200 openat(AT_FDCWD</w>, "/home/u/.ssh/id_rsa", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)\n${pid}    00:00:00.000300 socket(AF_INET, SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK, IPPROTO_IP) = 21<socket:[1]>\n${pid}    00:00:00.000400 connect(21<socket:[1]>, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("192.0.2.1")}, 16) = -1 ENETUNREACH (Network is unreachable)\n`;
const TRACE_ATTACK = `${EXEC}${ATTACK(8)}${EXIT}`;
const TRACE_CONNECT = `${EXEC}8     00:00:00.000300 socket(AF_INET, SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK, IPPROTO_IP) = 21<socket:[1]>\n8     00:00:00.000400 connect(21<socket:[1]>, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("192.0.2.7")}, 16) = -1 ENETUNREACH (Network is unreachable)\n${EXIT}`;
const INSTALL_ATTACK = (pid) => `${pid}    00:00:00.000100 execve("/bin/sh", ["/bin/sh", "-c", "node x.js"], 0x1 /* 3 vars */) = 0\n${ATTACK(pid)}${pid}    00:00:00.000600 +++ exited with 0 +++\n`;
const SUMMARY = `${SUMMARY_MARKER}${JSON.stringify({ generator: 'x', package: 'x', exitCalls: [], uncaught: [] })}\n`;

/** A fake InstallResult for a project. packages: { 'a': {version}, 'a/node_modules/c': {...}, ghost: null (no manifest) }.
 *  Every package gets an index.js and a README. */
function project({ packages = {}, deps = [], scriptsRun = [], traceText = '', error, noTrace = false, stdout = '' } = {}) {
  const root = mkdtempSync(join(scratch, `p${++n}-`));
  const installDir = join(root, 'install');
  mkdirSync(join(root, 'home')); mkdirSync(join(root, 'trace'));
  for (const [path, manifest] of Object.entries(packages)) {
    const dir = join(installDir, 'node_modules', path);
    mkdirSync(dir, { recursive: true });
    if (manifest !== null) writeFileSync(join(dir, 'package.json'), JSON.stringify(manifest));
    writeFileSync(join(dir, 'index.js'), 'module.exports = { sum: (a, b) => a + b };');
    writeFileSync(join(dir, 'README.md'), `# ${path}`);
  }
  mkdirSync(join(installDir, 'node_modules'), { recursive: true });
  const trace = join(root, 'trace', 'strace.log');
  if (!noTrace) writeFileSync(trace, traceText);
  return {
    package: { name: 'proj', version: '1.0.0', sha256: '' }, installDir,
    manifest: { name: 'proj', version: '1.0.0', dependencies: Object.fromEntries(deps.map((d) => [d, '*'])) },
    lifecycle: { preinstall: null, install: null, postinstall: null },
    scriptsRun, installedPackages: Object.entries(packages).map(([p, m]) => ({ name: p.split('/node_modules/').pop(), version: m?.version ?? '0.0.0' })),
    run: { exitCode: error ? 1 : 0, durationMs: 5, timedOut: false }, output: { stdout, stderr: error ? 'npm ERR! something\nnpm ERR! broke' : '' },
    warnings: [], network: [], trace: noTrace ? null : trace, ...(error ? { error } : {}),
  };
}
const man = (name, version = '1.0.0', extra = {}) => ({ name, version, main: 'index.js', ...extra });

/** Stand-in for the MXC SDK for the exercise runs. traceFor(call) decides what each run leaves behind;
 *  a call knows its program text and which package it is for (the name is a literal in the program). */
function fakeSandbox(traceFor = () => TRACE_OK) {
  const calls = [];
  return {
    calls,
    getPlatformSupport: () => ({ isSupported: true }),
    async run(opts) {
      const traceFile = /-o "([^"]+)"/.exec(opts.command)[1];
      const programFile = /"([^"]*\.taster-exercise-\d+\.cjs)"$/.exec(opts.command)[1];
      const program = readFileSync(programFile, 'utf8');
      const call = { index: calls.length, program, env: opts.environment,
        pkg: /"name":("(?:[^"\\]|\\.)*")/.exec(program) ? JSON.parse(/"name":("(?:[^"\\]|\\.)*")/.exec(program)[1]) : (/require\('([^']+)'\)/.exec(program)?.[1] ?? null),
        load: /"maxCalls":0\b/.test(program), model: program.includes('model generator') };
      calls.push(call);
      const t = traceFor(call);
      if (t === null) rmSync(traceFile); else writeFileSync(traceFile, t);
      return { exitCode: 0, stdout: SUMMARY, stderr: '', timedOut: false };
    },
  };
}
const EXERCISE_PREFIX = 'You write a short Node.js test program';
/** A fake model: the exercise request gets a valid program for demo-pkg, anything else (claims) gets text that is
 *  not JSON, so claims fall back to the static extractor. Records which kind of call it was. */
function fakeClient({ exercise = true, claims = false } = {}) {
  const calls = [];
  return { calls, messages: { create: async (req) => {
    const isExercise = String(req.system).startsWith(EXERCISE_PREFIX);
    calls.push(isExercise ? 'exercise' : 'claims');
    const text = !isExercise && claims ? JSON.stringify({ purpose: 'A small helper.', statements: [], suspicions: [] }) : isExercise && exercise ? JSON.stringify({ program: "const p = require('demo-pkg');\nsetTimeout(() => {}, 1500);", rationale: 'calls the documented API', callsPlanned: ['sum(1, 2)'] }) : 'not json';
    return { stop_reason: 'end_turn', usage: { input_tokens: 900, output_tokens: 300 }, content: [{ type: 'text', text }] };
  } } };
}
const run = (install, opts = {}) => checkProject('/unused', { llm: false, sandbox: fakeSandbox(), deps: { installPackage: async () => install }, ledger: join(scratch, `ledger-${++n}.jsonl`), ...opts });
const names = (r) => r.packages.map((p) => p.name);
const pkgOf = (r, name) => r.packages.find((p) => p.name === name);

test('a clean project: every installed package is listed, direct ones are exercised, the outcome is PASS', async () => {
  const sb = fakeSandbox();
  const r = await run(project({ deps: ['a', 'b'], packages: { a: man('a'), b: man('b'), c: man('c'), 'a/node_modules/d': man('d') } }), { sandbox: sb });
  assert.equal(r.outcome, 'PASS', JSON.stringify(r.reasons));
  assert.deepEqual(r.reasons, []);
  assert.deepEqual(names(r), ['a', 'b', 'c', 'd']);
  assert.deepEqual(r.packages.map((p) => p.direct), [true, true, false, false]);
  assert.deepEqual(r.packages.map((p) => p.group), ['dependencies', 'dependencies', null, null]);
  assert.equal(sb.calls.length, 4, 'a load run and an API run for each of the two direct dependencies');
  assert.deepEqual(pkgOf(r, 'a').exercise.runs.map((x) => `${x.kind}/${x.generator}`), ['load/template', 'api/template']);
  assert.equal(pkgOf(r, 'c').exercise.skipped, 'not a direct dependency');
  assert.deepEqual(pkgOf(r, 'c').exercise.runs, []);
  for (const p of r.packages) {
    assert.ok(p.metadata, `${p.name}: metadata`);
    assert.equal(p.claims.extractor, 'static');
    assert.ok(Array.isArray(p.comparison.findings), `${p.name}: compare ran`);
    assert.equal(p.jev.advisory, true, `${p.name}: placeholder weights, so Jev is advisory`);
    assert.equal(p.jev.rules.verdict, 'SAFE');
    assert.equal(p.jev.model.id, 'jev-lr-placeholder-v1');
    assert.deepEqual(p.stageErrors, []);
  }
  assert.equal(r.install.packages, 4);
  assert.deepEqual(r.install.verdict.verdict, 'SAFE');
  assert.equal(typeof r.timings.jev, 'number');
});

test('it writes evidence.json, verdict.json and report.json into the scratch directory, and the report is plain JSON', async () => {
  const r = await run(project({ deps: ['a'], packages: { a: man('a') } }));
  for (const f of ['evidence.json', 'verdict.json', 'report.json']) assert.ok(existsSync(join(r.workDir, f)), f);
  assert.deepEqual(JSON.parse(readFileSync(join(r.workDir, 'report.json'), 'utf8')).outcome, 'PASS');
  assert.doesNotThrow(() => JSON.stringify(r));
  assert.equal(typeof r.timings.total, 'number');
  for (const k of ['install', 'metadata', 'claims', 'exercise', 'compare']) assert.equal(typeof r.timings[k], 'number', k);
});

test('--fast skips stage 4 for everyone, runs nothing in the sandbox, and says what that leaves unchecked', async () => {
  const sb = fakeSandbox();
  const r = await run(project({ deps: ['a'], packages: { a: man('a'), c: man('c') } }), { sandbox: sb, fast: true });
  assert.equal(sb.calls.length, 0);
  assert.equal(r.outcome, 'PASS');
  assert.equal(pkgOf(r, 'a').exercise.skipped, '--fast');
  assert.equal(pkgOf(r, 'c').exercise.skipped, '--fast');
  assert.ok(r.notes.some((x) => /--fast/.test(x) && /require\(\)/.test(x)), r.notes.join('|'));
});

test('an install that did not complete: FAILED, later stages not run, and the note says so', async () => {
  const sb = fakeSandbox();
  const r = await run(project({ deps: ['a'], packages: { a: man('a') }, error: 'npm exited 1', noTrace: true }), { sandbox: sb });
  assert.equal(r.outcome, 'FAILED');
  assert.deepEqual(r.packages, []);
  assert.equal(sb.calls.length, 0);
  assert.match(r.reasons[0].why, /npm exited 1/);
  assert.ok(r.notes.some((x) => /stages 2-8b were not run/.test(x)), r.notes.join('|'));
  assert.equal(r.install.error, 'npm exited 1');
  assert.match(r.install.stderrTail, /npm ERR! broke/);
  assert.equal(r.install.evidence, null);
});

test('a malicious install script is still BLOCKED when the install then failed (malware breaks the run it rides on)', async () => {
  const r = await run(project({ deps: ['a'], packages: { a: man('a'), 'evil-dep': man('evil-dep') }, error: 'npm exited 1',
    scriptsRun: [{ pid: 20, package: 'evil-dep', event: 'postinstall' }], traceText: INSTALL_ATTACK(20) }));
  assert.equal(r.outcome, 'BLOCKED');
  assert.equal(r.reasons[0].stage, 'install');
  assert.match(r.reasons[0].package, /evil-dep/);
  assert.ok(r.reasons.some((x) => x.outcome === 'FAILED'));
  assert.deepEqual(r.packages, []);
});

test('a hostile dependency script: BLOCKED by the install rules, blamed on that package, and only that package sees it', async () => {
  const r = await run(project({ deps: ['a'], packages: { a: man('a'), 'evil-dep': man('evil-dep') },
    scriptsRun: [{ pid: 20, package: 'evil-dep', event: 'postinstall' }], traceText: INSTALL_ATTACK(20) }));
  assert.equal(r.outcome, 'BLOCKED');
  assert.equal(r.reasons[0].stage, 'install');
  assert.equal(r.reasons[0].package, 'evil-dep');
  assert.deepEqual(pkgOf(r, 'evil-dep').scriptsRan, ['postinstall']);
  assert.deepEqual(pkgOf(r, 'a').scriptsRan, []);
  assert.equal(pkgOf(r, 'evil-dep').rules.install.verdict, 'MALICIOUS');
  assert.equal(pkgOf(r, 'a').rules.install.verdict, 'SAFE');
  assert.ok(!r.notes.some((x) => /more than one installed package/.test(x)), 'one package, one script name: no ambiguity note');
});

test('an aliased package: its install script is attributed through the manifest name, not the folder name', async () => {
  const r = await run(project({ deps: ['alias-dir'], packages: { 'alias-dir': man('real-name') },
    scriptsRun: [{ pid: 20, package: 'real-name', event: 'postinstall' }], traceText: INSTALL_ATTACK(20) }));
  const p = pkgOf(r, 'alias-dir');
  assert.deepEqual(p.scriptNames, ['alias-dir', 'real-name']);
  assert.deepEqual(p.scriptsRan, ['postinstall']);
  assert.equal(p.rules.install.verdict, 'MALICIOUS');
});

test('two installed packages with one script name: both are attributed it, and a note says so', async () => {
  const r = await run(project({ deps: ['x'], packages: { x: man('x', '1.0.0'), 'y/node_modules/x': man('x', '2.0.0'), y: man('y') },
    scriptsRun: [{ pid: 20, package: 'x', event: 'postinstall' }], traceText: INSTALL_ATTACK(20) }));
  assert.ok(r.notes.some((x) => /more than one installed package/.test(x) && /x/.test(x)), r.notes.join('|'));
  assert.deepEqual(r.packages.filter((p) => p.name === 'x').map((p) => p.scriptsRan), [['postinstall'], ['postinstall']]);
  assert.deepEqual(r.packages.filter((p) => p.name === 'x').map((p) => p.direct), [true, false], 'a nested copy of a direct dependency\'s name is not the direct dependency (require() resolves the top-level one)');
});

test('a require()-time attack in a direct dependency: install is clean, the load run is MALICIOUS, so BLOCKED', async () => {
  const sb = fakeSandbox((c) => (c.pkg === 'evil-lib' && c.load ? TRACE_ATTACK : TRACE_OK));
  const r = await run(project({ deps: ['good', 'evil-lib'], packages: { good: man('good'), 'evil-lib': man('evil-lib') } }), { sandbox: sb });
  assert.equal(r.install.verdict.verdict, 'SAFE', 'the install-only check would have said SAFE');
  assert.equal(r.outcome, 'BLOCKED');
  assert.deepEqual([r.reasons[0].outcome, r.reasons[0].stage, r.reasons[0].package], ['BLOCKED', 'exercise', 'evil-lib@1.0.0']);
  assert.match(r.reasons[0].why, /load run/);
  // compare also objects (an undeclared credential read is HIGH), and it names the same package only
  assert.ok(r.reasons.every((x) => x.package === 'evil-lib@1.0.0'), 'the clean dependency is not blamed');
});

test('an API-only SUSPICIOUS behavior is reported but does not decide', async () => {
  const sb = fakeSandbox((c) => (!c.load ? TRACE_CONNECT : TRACE_OK));
  const r = await run(project({ deps: ['a'], packages: { a: man('a') } }), { sandbox: sb });
  assert.equal(pkgOf(r, 'a').exercise.runs[1].verdict.verdict, 'SUSPICIOUS');
  assert.equal(r.outcome, 'PASS');
  const f = pkgOf(r, 'a').comparison.findings;
  assert.ok(f.length > 0, 'compare saw the connect');
  assert.ok(!f.some((x) => /model run only/.test(x.summary + JSON.stringify(x.evidence))), 'the template run is not the model run');
});

test('--env-variants adds a NODE_ENV=production load run, which catches a production-only payload', async () => {
  const sb = fakeSandbox((c) => (c.env?.NODE_ENV === 'production' && c.load ? TRACE_ATTACK : TRACE_OK));
  const plain = await run(project({ deps: ['a'], packages: { a: man('a') } }), { sandbox: sb });
  assert.equal(plain.outcome, 'PASS');
  const r = await run(project({ deps: ['a'], packages: { a: man('a') } }), { sandbox: fakeSandbox((c) => (c.env?.NODE_ENV === 'production' && c.load ? TRACE_ATTACK : TRACE_OK)), envVariants: true });
  assert.equal(r.outcome, 'BLOCKED');
  assert.match(r.reasons[0].why, /with NODE_ENV=production/);
  assert.deepEqual(pkgOf(r, 'a').exercise.runs.map((x) => x.kind), ['load', 'load', 'api']);
});

test('a direct dependency whose package.json an install script deleted is still listed and exercised, and the check is FAILED for it', async () => {
  const sb = fakeSandbox();
  const r = await run(project({ deps: ['ghost'], packages: { ghost: null } }), { sandbox: sb });
  assert.equal(r.outcome, 'FAILED');
  assert.equal(sb.calls.length, 2, 'exercised anyway: require() still loads index.js');
  assert.ok(r.reasons.some((x) => x.stage === 'metadata' && /missing or unreadable/.test(x.why)), JSON.stringify(r.reasons));
  const evil = await run(project({ deps: ['ghost'], packages: { ghost: null } }), { sandbox: fakeSandbox((c) => (c.load ? TRACE_ATTACK : TRACE_OK)) });
  assert.equal(evil.outcome, 'BLOCKED', 'a payload behind a deleted manifest is no longer a PASS');
});

test('claims policy: model claims for direct and scripted packages only; --deep for all; llm:false for none', async () => {
  const packages = { a: man('a'), b: man('b'), c: man('c'), d: man('d') };
  const scriptsRun = [{ pid: 20, package: 'c', event: 'postinstall' }];
  const count = async (opts) => { const client = fakeClient({ exercise: false }); await run(project({ deps: ['a', 'b'], packages, scriptsRun, traceText: '' }), { client, ...opts }); return client.calls.filter((x) => x === 'claims').length; };
  assert.equal(await count({ llm: true }), 3, 'a, b (direct) and c (its script ran), not d');
  assert.equal(await count({ llm: true, deep: true }), 4);
  assert.equal(await count({ llm: false }), 0);
});

test('the model is not asked for a program when --no-llm or --fast; with it, once per direct dependency', async () => {
  const packages = { 'demo-pkg': man('demo-pkg'), other: man('other') };
  const off = fakeClient();
  await run(project({ deps: ['demo-pkg', 'other'], packages }), { client: off, llm: false });
  assert.deepEqual(off.calls, []);
  const fast = fakeClient();
  await run(project({ deps: ['demo-pkg', 'other'], packages }), { client: fast, llm: true, fast: true });
  assert.equal(fast.calls.filter((x) => x === 'exercise').length, 0);
  const on = fakeClient();
  await run(project({ deps: ['demo-pkg', 'other'], packages }), { client: on, llm: true });
  assert.equal(on.calls.filter((x) => x === 'exercise').length, 2);
});

test('behavior only the model-written program reached arrives at compare tagged "model": the first real via-model output', async () => {
  const sb = fakeSandbox((c) => (c.model ? TRACE_CONNECT : TRACE_OK));
  const client = fakeClient();
  const r = await run(project({ deps: ['demo-pkg'], packages: { 'demo-pkg': man('demo-pkg') } }), { sandbox: sb, client, llm: true });
  const p = pkgOf(r, 'demo-pkg');
  assert.deepEqual(p.exercise.runs.map((x) => `${x.kind}/${x.generator}`), ['load/template', 'api/template', 'api/llm']);
  assert.ok(p.comparison.findings.some((f) => /model run only/.test(f.summary + JSON.stringify(f.evidence))), JSON.stringify(p.comparison.findings));
  assert.equal(r.outcome, 'PASS', 'MEDIUM compare findings and an API-run SUSPICIOUS are reported, not decisive');
  const call = r.llm.calls.find((x) => x.stage === 'exercise');
  assert.equal(call.package, 'demo-pkg@1.0.0');
  assert.equal(typeof call.usd, 'number');
  assert.ok(p.exercise.modelReply.program.includes("require('demo-pkg')"), 'the model\'s program is kept for the report');
});

test('a model program the filter rejected is kept for the report but never run', async () => {
  const sb = fakeSandbox();
  const evil = { messages: { create: async (req) => ({ stop_reason: 'end_turn', usage: {}, content: [{ type: 'text', text: String(req.system).startsWith(EXERCISE_PREFIX)
    ? JSON.stringify({ program: "const p = require('demo-pkg'); require('child_process').execSync('id');", rationale: 'x', callsPlanned: [] }) : 'not json' }] }) } };
  const r = await run(project({ deps: ['demo-pkg'], packages: { 'demo-pkg': man('demo-pkg') } }), { sandbox: sb, client: evil, llm: true });
  assert.equal(sb.calls.length, 2);
  assert.ok(pkgOf(r, 'demo-pkg').exercise.modelReply.program.includes('execSync'));
  assert.ok(pkgOf(r, 'demo-pkg').exercise.notes.some((x) => /model program not used/.test(x)));
});

test('the exercise InstallResult for a package uses its folder name for both the package and the manifest (an alias still gets its model program)', async () => {
  const seen = [];
  const inst = project({ deps: ['alias-dir'], packages: { 'alias-dir': man('real-name', '2.0.0', { scripts: { postinstall: 'node x.js' } }) } });
  await run(inst, { deps: { installPackage: async () => inst, exerciseRuns: async (ir) => { seen.push(ir); return { runs: [], modelReply: null, notes: [] }; } } });
  assert.equal(seen.length, 1);
  assert.equal(seen[0].package.name, 'alias-dir');
  assert.equal(seen[0].manifest.name, 'alias-dir');
  assert.equal(seen[0].package.version, '2.0.0');
  assert.equal(seen[0].installDir, inst.installDir);
  assert.equal(seen[0].lifecycle.postinstall, 'node x.js');
});

test('a stage that throws for one package is FAILED for that package; the others still run', async () => {
  const inst = project({ deps: ['a', 'b'], packages: { a: man('a'), b: man('b') } });
  const sb = fakeSandbox();
  const r = await run(inst, { sandbox: sb, deps: { installPackage: async () => inst, exerciseRuns: async (ir, o) => {
    if (ir.package.name === 'a') throw new Error('boom');
    const { exerciseRuns } = await import('../src/exercise/runs.js');
    return exerciseRuns(ir, o);
  } } });
  assert.equal(r.outcome, 'FAILED');
  assert.deepEqual(r.reasons.map((x) => [x.stage, x.package]), [['exercise', 'a@1.0.0']]);
  assert.match(r.reasons[0].why, /boom/);
  assert.equal(pkgOf(r, 'b').exercise.runs.length, 2, 'b was exercised');
  assert.ok(r.notes.some((x) => /exercise.*a@1\.0\.0.*boom/.test(x)), r.notes.join('|'));
});

test('progress: one line per stage, in order; onRun hears every exercise run with its package', async () => {
  const lines = [], runs = [];
  await run(project({ deps: ['a'], packages: { a: man('a'), b: man('b') } }), { progress: (l) => lines.push(l), onRun: (p, r) => runs.push(`${p.name}:${r.kind}`) });
  const order = [/stage 1/, /stage 2/, /stage 3/, /stage 4/, /stage 7/, /stage 8b/];
  let at = -1;
  for (const re of order) { const i = lines.findIndex((l, j) => j > at && re.test(l)); assert.ok(i > at, `${re} after ${at}: ${lines.join(' | ')}`); at = i; }
  assert.deepEqual(runs, ['a:load', 'a:api']);
});

test('onRun hears each run in the same shape the report stores (so the live line and the report agree)', async () => {
  const live = [];
  const r = await run(project({ deps: ['a'], packages: { a: man('a') } }), { onRun: (p, x) => live.push(x) });
  const stored = r.packages.find((p) => p.name === 'a').exercise.runs;
  assert.equal(live.length, stored.length);
  for (const [i, x] of live.entries()) {
    assert.ok(x.run && typeof x.run.durationMs === 'number', 'run.durationMs, not result.run');
    assert.deepEqual(x, stored[i]);
  }
});

test('LLM stages off are said so (no key, or TASTER_NO_LLM), but not when --no-llm was asked for', async () => {
  const inst = () => project({ deps: ['a'], packages: { a: man('a') } });
  const nokey = await run(inst(), { llm: undefined, available: () => false });
  assert.ok(nokey.notes.some((x) => /LLM stages off: no API key/.test(x)), nokey.notes.join('|'));
  const asked = await run(inst(), { llm: false });
  assert.ok(!asked.notes.some((x) => /LLM stages off/.test(x)));
});

test('a stage failure in stage 2 or 3 is not hidden: it becomes FAILED, never a clean PASS', async () => {
  const inst = project({ deps: ['a'], packages: { a: man('a') } });
  const r = await run(inst, { deps: { installPackage: async () => inst, checkMetadata: () => { throw new Error('metadata bug'); } } });
  assert.equal(r.outcome, 'FAILED');
  assert.ok(r.reasons.some((x) => x.stage === 'metadata' && /metadata bug/.test(x.why)), JSON.stringify(r.reasons));
});

test('the install is judged with its integrity checks: a script npm announced that left no trace log is BLOCKED (RT-7)', async () => {
  const r = await run(project({ deps: ['a'], packages: { a: man('a'), 'evil-dep': man('evil-dep') }, stdout: '> evil-dep@1.0.0 postinstall\n> node x.js\n' }));
  assert.equal(r.install.verdict.verdict, 'MALICIOUS');
  assert.ok(r.install.verdict.findings.some((f) => f.rule === 'TRACE_MISSING'));
  assert.equal(r.outcome, 'BLOCKED');
  // the finding names that package's own script, so its row (and later Jev's rules floor) show it too
  assert.ok(pkgOf(r, 'evil-dep').rules.install.findings.some((f) => f.rule === 'TRACE_MISSING'));
  assert.equal(pkgOf(r, 'evil-dep').rules.install.verdict, 'MALICIOUS');
  assert.ok(!pkgOf(r, 'a').rules.install.findings.some((f) => f.rule === 'TRACE_MISSING'));
});

test('the project directory is passed to the install as a project source, and an install that throws propagates (the CLI turns it into FAILED)', async () => {
  let req;
  await checkProject('/some/dir', { llm: false, deps: { installPackage: async (r) => { req = r; return project({ deps: [], packages: {} }); } } });
  assert.deepEqual(req, { source: { kind: 'project', dir: '/some/dir' } });
  await assert.rejects(checkProject('/x', { llm: false, deps: { installPackage: async () => { throw new Error('no package.json'); } } }), /no package.json/);
});

test('metadata is told whether the package has a binding.gyp (a native build)', async () => {
  const inst = project({ deps: ['a'], packages: { a: man('a'), b: man('b') } });
  writeFileSync(join(inst.installDir, 'node_modules', 'a', 'binding.gyp'), '{}');
  const seen = {};
  const { checkMetadata } = await import('../src/metadata/metadata.js');
  await run(inst, { deps: { installPackage: async () => inst, checkMetadata: (m, o) => { seen[m.name] = o.hasBindingGyp; return checkMetadata(m, o); } } });
  assert.deepEqual(seen, { a: true, b: false });
});

test('a claims stage that throws is FAILED for that package; compare still runs for it (no claims) and the others are untouched', async () => {
  const inst = project({ deps: ['a', 'b'], packages: { a: man('a'), b: man('b') } });
  const { extractClaims } = await import('../src/claims/claims.js');
  const r = await run(inst, { deps: { installPackage: async () => inst, extractClaims: async (d, o) => { if (d.endsWith('/a')) throw new Error('claims bug'); return extractClaims(d, o); } } });
  assert.equal(r.outcome, 'FAILED');
  assert.deepEqual(r.reasons.map((x) => [x.stage, x.package]), [['claims', 'a@1.0.0']]);
  assert.equal(pkgOf(r, 'a').claims, null);
  assert.ok(Array.isArray(pkgOf(r, 'a').comparison.findings), 'compare ran without claims');
  assert.equal(pkgOf(r, 'b').claims.extractor, 'static');
});

test('a compare stage that throws is FAILED for that package, never a clean PASS', async () => {
  const inst = project({ deps: ['a'], packages: { a: man('a') } });
  const r = await run(inst, { deps: { installPackage: async () => inst, compareClaims: () => { throw new Error('compare bug'); } } });
  assert.equal(r.outcome, 'FAILED');
  assert.deepEqual(r.reasons.map((x) => [x.stage, x.package]), [['compare', 'a@1.0.0']]);
  assert.equal(pkgOf(r, 'a').comparison, null);
});

test('an install trace that cannot be read is FAILED (not traced), not a throw and not a PASS', async () => {
  const inst = project({ deps: ['a'], packages: { a: man('a') } });
  inst.trace = join(inst.installDir, '..', 'trace', 'does-not-exist.log');
  const sb = fakeSandbox();
  const r = await run(inst, { sandbox: sb });
  assert.equal(r.outcome, 'FAILED');
  assert.equal(sb.calls.length, 0);
  assert.ok(r.notes.some((x) => /install trace could not be read/.test(x)), r.notes.join('|'));
  assert.equal(r.install.evidence, null);
});

test('an install that timed out with a clean trace is FAILED (the rules cannot call a cut-off install SAFE)', async () => {
  const inst = project({ deps: ['a'], packages: { a: man('a') } });
  inst.run = { exitCode: -1, durationMs: 120000, timedOut: true };
  const r = await run(inst);
  assert.equal(r.install.verdict.verdict, 'UNKNOWN');
  assert.equal(r.outcome, 'FAILED');
  assert.ok(r.reasons.some((x) => x.stage === 'install'), JSON.stringify(r.reasons));
});

test('model cost is accounted: every claims call and the program call are listed, and the ledger delta matches', async () => {
  const client = fakeClient({ claims: true });
  const r = await run(project({ deps: ['demo-pkg', 'other'], packages: { 'demo-pkg': man('demo-pkg'), other: man('other'), c: man('c') } }), { client, llm: true });
  const stages = r.llm.calls.map((x) => `${x.stage}:${x.package}`).sort();
  assert.deepEqual(stages, ['claims:demo-pkg@1.0.0', 'claims:other@1.0.0', 'exercise:demo-pkg@1.0.0', 'exercise:other@1.0.0']);
  assert.equal(r.llm.calls.filter((x) => x.stage === 'claims').length, 2, 'c is neither direct nor scripted');
  assert.ok(r.llm.usd > 0);
  assert.ok(Math.abs(r.llm.ledgerUsd - r.llm.usd) < 1e-9, `${r.llm.ledgerUsd} vs ${r.llm.usd}`);
  const none = await run(project({ deps: ['a'], packages: { a: man('a') } }));
  assert.equal(none.llm.usd, 0);
  assert.equal(none.llm.ledgerUsd, 0);
  assert.deepEqual(none.llm.calls, []);
});

// ---- stage 8b Jev ---------------------------------------------------------------------------------------------------
/** A Jev stand-in that records what it was handed and answers as told. */
const spyJev = (answer = {}) => {
  const seen = [], opts = [];
  const jevJudge = (inputs, o) => { seen.push(inputs); opts.push(o); return { label: 'SAFE', pMalicious: 0.01, confidence: 0.99, decision: 'ALLOW', advisory: true, explanation: [], rules: inputs.rulesVerdict, model: { id: 'spy', trainedOn: 'x', samples: 0 }, notes: [], ...answer }; };
  return { seen, opts, jevJudge };
};
const hasNet = (ev) => ev.network.length > 0;

test('Jev is handed the package\'s own evidence, stage results and the DECISIVE rules verdict, and reads the worst exercise run', async () => {
  const spy = spyJev();
  const inst = project({ deps: ['a'], packages: { a: man('a'), c: man('c') } });
  const sb = fakeSandbox((c) => (!c.load ? TRACE_CONNECT : TRACE_OK));
  const r = await run(inst, { sandbox: sb, deps: { installPackage: async () => inst, jevJudge: spy.jevJudge } });
  assert.equal(spy.seen.length, 2, 'once per installed package');
  const a = spy.seen[0], pa = pkgOf(r, 'a');
  assert.equal(a.installEvidence.source, 'install');
  assert.equal(a.exerciseEvidence.source, 'exercise');
  assert.ok(hasNet(a.exerciseEvidence), 'the API run (SUSPICIOUS: a connect) is the worst, not the quiet load run');
  assert.equal(a.rulesVerdict.verdict, 'SAFE', 'an API run\'s SUSPICIOUS is not decisive, so it is not in the baseline');
  assert.deepEqual(a.metadata, pa.metadata);
  assert.deepEqual(a.claims, pa.claims);
  assert.deepEqual(a.comparison, pa.comparison);
  assert.deepEqual(pa.jev.rules, a.rulesVerdict, 'the result carries the verdict Jev was given');
  const c = spy.seen[1];
  assert.equal(c.exerciseEvidence, undefined, 'a transitive package was not exercised: Jev is told by the missing slot, not by an empty run');
  assert.equal(c.rulesVerdict.verdict, 'SAFE');
});

test('a MALICIOUS API run is in the baseline Jev gets, and its evidence is the one Jev reads', async () => {
  const spy = spyJev();
  const inst = project({ deps: ['a'], packages: { a: man('a') } });
  const sb = fakeSandbox((c) => (!c.load ? TRACE_ATTACK : TRACE_OK));
  const r = await run(inst, { sandbox: sb, deps: { installPackage: async () => inst, jevJudge: spy.jevJudge } });
  assert.equal(r.outcome, 'BLOCKED');
  assert.equal(spy.seen[0].rulesVerdict.verdict, 'MALICIOUS');
  assert.ok(hasNet(spy.seen[0].exerciseEvidence));
});

test('--fast: Jev still judges the install, with no exercise evidence', async () => {
  const spy = spyJev();
  const inst = project({ deps: ['a'], packages: { a: man('a') } });
  const r = await run(inst, { fast: true, deps: { installPackage: async () => inst, jevJudge: spy.jevJudge } });
  assert.equal(spy.seen.length, 1);
  assert.equal(spy.seen[0].exerciseEvidence, undefined);
  assert.equal(pkgOf(r, 'a').jev.model.id, 'spy');
});

test('an ADVISORY Jev BLOCK does not change the outcome; a trained one does, blamed on the jev stage', async () => {
  const inst = project({ deps: ['a'], packages: { a: man('a') } });
  const go = (advisory) => run(inst, { deps: { installPackage: async () => inst, jevJudge: spyJev({ decision: 'BLOCK', pMalicious: 0.99, advisory }).jevJudge } });
  const adv = await go(true);
  assert.equal(adv.outcome, 'PASS');
  assert.equal(pkgOf(adv, 'a').jev.decision, 'BLOCK', 'but it is in the report');
  const trained = await go(false);
  assert.equal(trained.outcome, 'BLOCKED');
  assert.deepEqual(trained.reasons.map((x) => [x.stage, x.package]), [['jev', 'a@1.0.0']]);
});

test('a Jev that throws for one package is FAILED for that package, never a clean PASS; the others keep their result', async () => {
  const inst = project({ deps: ['a', 'b'], packages: { a: man('a'), b: man('b') } });
  const ok = spyJev();
  const jevJudge = (inputs) => { if (inputs.metadata?.package?.name === 'a' || /\ba@/.test(JSON.stringify(inputs.comparison?.package ?? ''))) throw new Error('jev boom'); return ok.jevJudge(inputs); };
  const r = await run(inst, { deps: { installPackage: async () => inst, jevJudge } });
  assert.equal(r.outcome, 'FAILED');
  assert.deepEqual(r.reasons.map((x) => [x.stage, x.package]), [['jev', 'a@1.0.0']]);
  assert.match(r.reasons[0].why, /jev boom/);
  assert.equal(pkgOf(r, 'a').jev, null);
  assert.equal(pkgOf(r, 'b').jev.model.id, 'spy');
  assert.ok(r.notes.some((x) => /Jev failed for a@1\.0\.0.*jev boom/.test(x)), r.notes.join('|'));
  assert.deepEqual(pkgOf(r, 'a').stageErrors, [{ stage: 'jev', error: 'jev boom' }]);
});

test('Jev is in report.json, and the report with the real (placeholder) Jev survives a JSON round trip', async () => {
  const inst = project({ deps: ['a'], packages: { a: man('a') } });
  const r = await run(inst, { deps: { installPackage: async () => inst } });
  const onDisk = JSON.parse(readFileSync(join(r.workDir, 'report.json'), 'utf8'));
  assert.deepEqual(onDisk.packages[0].jev, r.packages[0].jev);
  assert.equal(onDisk.packages[0].jev.advisory, true);
  assert.deepEqual(JSON.parse(JSON.stringify(r)), r);
});

test('Jev reads each package\'s OWN install evidence: a hostile sibling\'s script is not in a clean package\'s input', async () => {
  const spy = spyJev();
  const inst = project({ deps: ['a'], packages: { a: man('a'), 'evil-dep': man('evil-dep') }, scriptsRun: [{ pid: 20, package: 'evil-dep', event: 'postinstall' }], traceText: INSTALL_ATTACK(20) });
  await run(inst, { deps: { installPackage: async () => inst, jevJudge: spy.jevJudge } });
  const [a, evil] = spy.seen;
  assert.equal(a.installEvidence.processes.length, 0, 'the clean package has no install processes');
  assert.equal(a.rulesVerdict.verdict, 'SAFE');
  assert.ok(evil.installEvidence.processes.length > 0, 'the hostile one has its own');
  assert.equal(evil.rulesVerdict.verdict, 'MALICIOUS');
});

test('Jev is told which package each judgment is for (the evaluation runner picks out one package by it)', async () => {
  const spy = spyJev();
  const inst = project({ deps: ['a'], packages: { a: man('a', '2.5.0'), c: man('c') } });
  await run(inst, { deps: { installPackage: async () => inst, jevJudge: spy.jevJudge } });
  assert.deepEqual(spy.opts.map((o) => o?.package), [{ name: 'a', version: '2.5.0' }, { name: 'c', version: '1.0.0' }]);
});
