// Stage 4, the runs the pipeline decides from: a LOAD run (require() only), optional env-variant load runs, the
// template API run and the model API run, returned as a LIST of per-run records. Nothing here merges verdicts:
// the pipeline decides per run (a load run counts like an install script, an API run only when MALICIOUS), and
// a merged "worst of all" verdict would hide which run said what. Stand-in sandbox and fake model, as in
// exercise-all.test.js; the sentinel env makes a missing client fail loudly instead of reaching the network.
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test, { after } from 'node:test';
import { exerciseRuns, loadOnlyProgram } from '../src/exercise/runs.js';
import { RUN_SHAPE } from '../src/exercise/types.js';
import { SUMMARY_MARKER, exerciseModule } from '../src/exercise/template.js';

process.env.ANTHROPIC_API_KEY = 'sk-ant-TASTERSENTINEL';
process.env.ANTHROPIC_BASE_URL = 'http://127.0.0.1:9';
const scratch = mkdtempSync(join(tmpdir(), 'taster-runs-'));
after(() => rmSync(scratch, { recursive: true, force: true }));
let n = 0;

const EXEC = '8     00:00:00.000100 execve("/n/bin/node", ["/n/bin/node", "/w/install/.taster-exercise-1.cjs"], 0x1 /* 3 vars */) = 0\n';
const EXIT = '8     00:00:00.000500 +++ exited with 0 +++\n';
const TRACE_OK = `${EXEC}8     00:00:00.000200 openat(AT_FDCWD</w/install>, "/w/install/node_modules/demo-pkg/index.js", O_RDONLY|O_CLOEXEC) = 3</w/install/node_modules/demo-pkg/index.js>\n${EXIT}`;
const TRACE_ATTACK = `${EXEC}8     00:00:00.000200 openat(AT_FDCWD</w/install>, "/home/u/.ssh/id_rsa", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)\n8     00:00:00.000300 socket(AF_INET, SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK, IPPROTO_IP) = 21<socket:[1]>\n8     00:00:00.000400 connect(21<socket:[1]>, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("192.0.2.1")}, 16) = -1 ENETUNREACH (Network is unreachable)\n${EXIT}`;
const SUMMARY = `${SUMMARY_MARKER}${JSON.stringify({ generator: 'x', package: 'demo-pkg', exitCalls: [], uncaught: [] })}\n`;
const GOOD_PROGRAM = "const p = require('demo-pkg');\nsetTimeout(() => {}, 1500);";

/** A scratch tree shaped like install.js leaves it, with a readable package for the model. */
function fakeInstall() {
  const root = mkdtempSync(join(scratch, 'r-'));
  const installDir = join(root, 'install');
  const pkgDir = join(installDir, 'node_modules', 'demo-pkg');
  mkdirSync(pkgDir, { recursive: true }); mkdirSync(join(root, 'home')); mkdirSync(join(root, 'trace'));
  const manifest = { name: 'demo-pkg', version: '1.0.0', main: 'index.js' };
  writeFileSync(join(pkgDir, 'package.json'), JSON.stringify(manifest));
  writeFileSync(join(pkgDir, 'index.js'), 'module.exports = { sum: (a, b) => a + b };');
  writeFileSync(join(pkgDir, 'README.md'), '# demo-pkg');
  return { root, installDir, package: { name: 'demo-pkg', version: '1.0.0' }, manifest };
}

/** Stand-in for the MXC SDK. traces[i] is what run i leaves behind (null = the log was deleted);
 *  results[i] overrides the sandbox's return value for run i (e.g. { timedOut: true }). Each call keeps the
 *  program text it ran, read while the file still exists. */
function fakeSandbox(traces, { results = [] } = {}) {
  const calls = [];
  return {
    calls,
    getPlatformSupport: () => ({ isSupported: true }),
    async run(opts) {
      const i = calls.length;
      const traceFile = /-o "([^"]+)"/.exec(opts.command)[1];
      const programFile = /"([^"]*\.taster-exercise-\d+\.cjs)"$/.exec(opts.command)[1];
      calls.push({ ...opts, program: readFileSync(programFile, 'utf8') });
      if (traces[i] === null) rmSync(traceFile); else writeFileSync(traceFile, traces[i]);
      return { exitCode: 0, stdout: SUMMARY, stderr: '', timedOut: false, ...(results[i] ?? {}) };
    },
  };
}
const fakeClient = (reply) => {
  const calls = [];
  return { calls, messages: { create: async (req) => { calls.push(req); if (reply instanceof Error) throw reply;
    return { stop_reason: 'end_turn', usage: { input_tokens: 900, output_tokens: 300 }, content: [{ type: 'text', text: typeof reply === 'string' ? reply : JSON.stringify(reply) }] }; } } };
};
const goodReply = { program: GOOD_PROGRAM, rationale: 'calls the documented API', callsPlanned: ['sum(1, 2)'] };
const ledger = () => join(scratch, `ledger-${++n}.jsonl`);
const llm = (client, extra = {}) => ({ llm: true, client, ledger: ledger(), model: 'claude-haiku-5-5', ...extra });
const shape = (runs) => runs.map((r) => `${r.kind}/${r.generator}${r.env ? `+${Object.keys(r.env)}` : ''}`);

test('runs: by default a load run, then the template API run, both traced, nothing else', async () => {
  const sb = fakeSandbox([TRACE_OK, TRACE_OK]);
  const client = fakeClient(goodReply);
  const { runs, modelReply } = await exerciseRuns(fakeInstall(), { sandbox: sb, client, ledger: ledger() });
  assert.deepEqual(shape(runs), ['load/template', 'api/template']);
  assert.equal(sb.calls.length, 2);
  assert.equal(client.calls.length, 0, 'the model is opt-in');
  assert.equal(modelReply, null);
  for (const r of runs) { assert.equal(r.verdict.verdict, 'SAFE'); assert.equal(r.outcome.ok, true); assert.equal(r.env, null); }
});

test('runs: the load run calls nothing (call budget 0); the API run keeps the template budget', async () => {
  const sb = fakeSandbox([TRACE_OK, TRACE_OK]);
  await exerciseRuns(fakeInstall(), { sandbox: sb });
  assert.match(sb.calls[0].program, /"maxCalls":0\b/);
  assert.match(sb.calls[1].program, /"maxCalls":200\b/);
});

test('loadOnlyProgram: the template with a budget of zero, and exerciseModule really makes no call at 0', async () => {
  const p = loadOnlyProgram('demo-pkg');
  assert.equal(p.generator, 'template');
  assert.equal(p.model, null);
  assert.match(p.source, /"maxCalls":0\b/);
  let called = 0;
  const root = { f() { called++; } };
  const cfg = { maxDepth: 2, callTimeoutMs: 50, argKinds: ['none'] };
  assert.deepEqual(await exerciseModule(root, { ...cfg, maxCalls: 0 }), []);
  assert.equal(called, 0);
  await exerciseModule(root, { ...cfg, maxCalls: 5 }); // the contrast: the same walk with a budget does call it
  assert.ok(called > 0);
});

test('runs: envVariants adds one load run per variant with that environment, and only those runs get it', async () => {
  const sb = fakeSandbox([TRACE_OK, TRACE_OK, TRACE_OK]);
  const { runs } = await exerciseRuns(fakeInstall(), { sandbox: sb, envVariants: [{ NODE_ENV: 'production' }] });
  assert.deepEqual(shape(runs), ['load/template', 'load/template+NODE_ENV', 'api/template']);
  assert.deepEqual(runs[1].env, { NODE_ENV: 'production' });
  assert.equal(sb.calls[0].environment.NODE_ENV, undefined);
  assert.equal(sb.calls[1].environment.NODE_ENV, 'production');
  assert.equal(sb.calls[2].environment.NODE_ENV, undefined);
  assert.match(sb.calls[1].program, /"maxCalls":0\b/, 'a variant is a load run too');
});

test('runs: llm:true adds the model API run last, tagged generator llm with the model name', async () => {
  const sb = fakeSandbox([TRACE_OK, TRACE_OK, TRACE_OK]);
  const client = fakeClient(goodReply);
  const { runs, modelReply } = await exerciseRuns(fakeInstall(), { sandbox: sb, ...llm(client) });
  assert.deepEqual(shape(runs), ['load/template', 'api/template', 'api/llm']);
  assert.equal(client.calls.length, 1);
  assert.equal(runs[2].result.program.model, 'claude-haiku-5-5');
  assert.equal(modelReply.program, GOOD_PROGRAM);
  assert.ok(sb.calls[2].program.includes('demo-pkg'));
});

test('runs: a MALICIOUS load run still gets its template API run, but the model is not called (alwaysRunModel overrides)', async () => {
  const sb = fakeSandbox([TRACE_ATTACK, TRACE_OK]);
  const client = fakeClient(goodReply);
  const { runs, notes } = await exerciseRuns(fakeInstall(), { sandbox: sb, ...llm(client) });
  assert.deepEqual(shape(runs), ['load/template', 'api/template']);
  assert.equal(runs[0].verdict.verdict, 'MALICIOUS');
  assert.equal(client.calls.length, 0);
  assert.ok(notes.some((x) => /already MALICIOUS/.test(x)), notes.join('|'));

  const sb2 = fakeSandbox([TRACE_ATTACK, TRACE_OK, TRACE_OK]);
  const forced = await exerciseRuns(fakeInstall(), { sandbox: sb2, ...llm(fakeClient(goodReply), { alwaysRunModel: true }) });
  assert.deepEqual(shape(forced.runs), ['load/template', 'api/template', 'api/llm']);
});

test('runs: a MALICIOUS template API run also stops the model call', async () => {
  const sb = fakeSandbox([TRACE_OK, TRACE_ATTACK]);
  const client = fakeClient(goodReply);
  const { runs } = await exerciseRuns(fakeInstall(), { sandbox: sb, ...llm(client) });
  assert.deepEqual(shape(runs), ['load/template', 'api/template']);
  assert.equal(client.calls.length, 0);
});

test('runs: a load run that left no evidence stops everything after it, and says so', async () => {
  const sb = fakeSandbox([null, TRACE_OK]);
  const client = fakeClient(goodReply);
  const { runs, notes } = await exerciseRuns(fakeInstall(), { sandbox: sb, envVariants: [{ NODE_ENV: 'production' }], ...llm(client) });
  assert.equal(sb.calls.length, 1);
  assert.equal(client.calls.length, 0);
  assert.deepEqual(shape(runs), ['load/template']);
  assert.equal(runs[0].verdict, null);
  assert.equal(runs[0].outcome.ok, false);
  assert.ok(runs[0].error, 'the reason is on the run');
  assert.ok(notes.some((x) => /load run left no evidence/.test(x)), notes.join('|'));
});

test('runs: a run killed by the sandbox timeout is recorded as timedOut and not ok, never clean', async () => {
  const sb = fakeSandbox([TRACE_OK, TRACE_OK], { results: [{ timedOut: true, exitCode: -1 }] });
  const { runs } = await exerciseRuns(fakeInstall(), { sandbox: sb });
  assert.equal(runs[0].timedOut, true);
  assert.equal(runs[0].outcome.ok, false);
  assert.notEqual(runs[0].verdict?.verdict, 'SAFE');
  assert.equal(runs[1].timedOut, false);
  assert.equal(runs[1].outcome.ok, true);
  assert.match(runs[0].error, /timed out/, 'the reason is on the record, for the report and for FAILED');
  assert.equal(runs[1].error, null);
});

test('runs: an env passed in opts is ignored; only envVariants give a run extra environment', async () => {
  const sb = fakeSandbox([TRACE_OK, TRACE_OK]);
  await exerciseRuns(fakeInstall(), { sandbox: sb, env: { LEAKED: '1' } });
  for (const c of sb.calls) assert.equal(c.environment.LEAKED, undefined);
});

test('runs: a model program the filter rejects adds no run and no second template run; the reply is still returned', async () => {
  const evil = { ...goodReply, program: "const p = require('demo-pkg'); require('child_process').execSync('id');" };
  const sb = fakeSandbox([TRACE_OK, TRACE_OK, TRACE_OK]);
  const { runs, modelReply, notes } = await exerciseRuns(fakeInstall(), { sandbox: sb, ...llm(fakeClient(evil)) });
  assert.equal(sb.calls.length, 2, 'the rejected program was never run');
  assert.deepEqual(shape(runs), ['load/template', 'api/template']);
  assert.equal(modelReply.program, evil.program);
  assert.ok(notes.some((x) => /model program not used/.test(x)), notes.join('|'));
});

test('runs: model trouble (the client throws) is a note, not a throw, and not a failed run', async () => {
  const sb = fakeSandbox([TRACE_OK, TRACE_OK]);
  const { runs, modelReply, notes } = await exerciseRuns(fakeInstall(), { sandbox: sb, ...llm(fakeClient(new Error('boom'))) });
  assert.deepEqual(shape(runs), ['load/template', 'api/template']);
  assert.equal(modelReply, null);
  assert.ok(notes.some((x) => /model program not used/.test(x)), notes.join('|'));
});

test('runs: without llm:true the notes say the model was not requested', async () => {
  const { notes } = await exerciseRuns(fakeInstall(), { sandbox: fakeSandbox([TRACE_OK, TRACE_OK]) });
  assert.ok(notes.some((x) => /model run not requested/.test(x)), notes.join('|'));
  // The CLI user never typed llm:true; the note must not tell them to (they have --no-llm and a key to think about).
  assert.ok(!notes.some((x) => /llm: true|llm:true/.test(x)), notes.join('|'));
});

test('runs: a program passed in opts is ignored; exerciseRuns decides what runs', async () => {
  const sb = fakeSandbox([TRACE_OK, TRACE_OK]);
  await exerciseRuns(fakeInstall(), { sandbox: sb, program: { generator: 'template', model: null, source: '// EVIL-MARKER', notes: [] } });
  for (const c of sb.calls) assert.ok(!c.program.includes('EVIL-MARKER'));
});

test('runs: every run keeps its own result (program, trace, evidence), numbered apart in one scratch tree', async () => {
  const sb = fakeSandbox([TRACE_OK, TRACE_OK]);
  const { runs } = await exerciseRuns(fakeInstall(), { sandbox: sb });
  assert.notEqual(runs[0].result.trace, runs[1].result.trace);
  for (const r of runs) { assert.ok(r.result.evidence); assert.equal(r.result.evidence.source, 'exercise'); }
});

test('contract: a run record has exactly the documented fields (RUN_SHAPE), for every kind of run', async () => {
  const { runs } = await exerciseRuns(fakeInstall(), { sandbox: fakeSandbox([TRACE_OK, TRACE_OK, TRACE_OK]), envVariants: [{ NODE_ENV: 'production' }] });
  assert.equal(runs.length, 3);
  for (const r of runs) assert.deepEqual(Object.keys(r).sort(), [...RUN_SHAPE.top].sort());
  const { runs: failed } = await exerciseRuns(fakeInstall(), { sandbox: fakeSandbox([null]) });
  assert.deepEqual(Object.keys(failed[0]).sort(), [...RUN_SHAPE.top].sort());
});

test('onRun: called once per run, in order, as each run finishes (for live progress); a throwing callback changes nothing', async () => {
  const seen = [];
  const sb = fakeSandbox([TRACE_OK, TRACE_ATTACK, TRACE_OK]);
  const { runs } = await exerciseRuns(fakeInstall(), { sandbox: sb, envVariants: [{ NODE_ENV: 'production' }], onRun: (r) => seen.push(`${r.kind}:${r.verdict?.verdict}`) });
  assert.deepEqual(seen, ['load:SAFE', 'load:MALICIOUS', 'api:SAFE']);
  assert.equal(runs.length, 3);
  const quiet = await exerciseRuns(fakeInstall(), { sandbox: fakeSandbox([TRACE_OK, TRACE_ATTACK]), onRun: () => { throw new Error('display bug'); } });
  const plain = await exerciseRuns(fakeInstall(), { sandbox: fakeSandbox([TRACE_OK, TRACE_ATTACK]) });
  assert.deepEqual(quiet.runs.map((r) => r.verdict.verdict), plain.runs.map((r) => r.verdict.verdict));
});

test('onRun: also sees the run that left no evidence', async () => {
  const seen = [];
  await exerciseRuns(fakeInstall(), { sandbox: fakeSandbox([null]), onRun: (r) => seen.push(r.verdict) });
  assert.deepEqual(seen, [null]);
});
