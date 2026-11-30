// Stage 4c part 3c: the whole exercise stage, template run then (optionally) the model-program run, with the
// verdicts combined. No real sandbox and no real model: a stand-in sandbox plays each run (writing whatever
// trace a scenario needs) and a fake client plays the model; the sentinel env makes a missing client fail
// loudly instead of reaching the network.
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test, { after } from 'node:test';
import { exerciseAll } from '../src/exercise/exercise-all.js';
import { SUMMARY_MARKER } from '../src/exercise/template.js';

process.env.ANTHROPIC_API_KEY = 'sk-ant-TASTERSENTINEL';
process.env.ANTHROPIC_BASE_URL = 'http://127.0.0.1:9';
const scratch = mkdtempSync(join(tmpdir(), 'taster-exall-'));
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

/** Stand-in for the MXC SDK; `traces[i]` is what run i leaves behind (null = no trace written). */
function fakeSandbox(traces, { onRun } = {}) {
  const calls = [];
  return {
    calls,
    getPlatformSupport: () => ({ isSupported: true }),
    async run(opts) {
      const i = calls.length;
      calls.push(opts);
      const traceFile = /-o "([^"]+)"/.exec(opts.command)[1];
      const programFile = /"([^"]*\.taster-exercise-\d+\.cjs)"$/.exec(opts.command)[1];
      // null = the package deleted its trace (the file is reserved before the run, so a bare "no write" is an empty trace).
      if (traces[i] === null) rmSync(traceFile); else writeFileSync(traceFile, traces[i]);
      onRun?.({ i, traceFile, programFile });
      return { exitCode: 0, stdout: SUMMARY, stderr: '', timedOut: false };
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

test('all: the model is opt-in; without llm:true there is one run and no model call', async () => {
  const sb = fakeSandbox([TRACE_OK]);
  const client = fakeClient(goodReply);
  const r = await exerciseAll(fakeInstall(), { sandbox: sb, client, ledger: ledger() });
  assert.equal(sb.calls.length, 1);
  assert.equal(client.calls.length, 0);
  assert.equal(r.model, null);
  assert.match(r.modelSkipped, /not requested/);
  assert.equal(r.verdict.verdict, 'SAFE');
  assert.equal(r.template.result.program.generator, 'template');
});

test('all: with llm:true, the template runs first and the model program second, in the same scratch tree', async () => {
  const sb = fakeSandbox([TRACE_OK, TRACE_OK]);
  const inst = fakeInstall();
  const r = await exerciseAll(inst, { sandbox: sb, ...llm(fakeClient(goodReply)) });
  assert.equal(sb.calls.length, 2);
  assert.equal(r.template.result.program.generator, 'template');
  assert.equal(r.model.result.program.generator, 'llm');
  assert.equal(r.modelSkipped, null);
  assert.equal(r.verdict.verdict, 'SAFE');
  const [first, second] = sb.calls.map((c) => /"([^"]*\.taster-exercise-\d+\.cjs)"$/.exec(c.command)[1]);
  assert.notEqual(first, second, 'each run has its own program file');
  assert.ok(!readFileSync(first, 'utf8').includes(GOOD_PROGRAM), 'run 1 is the template');
  assert.ok(readFileSync(second, 'utf8').includes(GOOD_PROGRAM), 'run 2 is the model program');
});

test('all: an attack only the model run reaches convicts, and the notes say it was model-only', async () => {
  const sb = fakeSandbox([TRACE_OK, TRACE_ATTACK]);
  const r = await exerciseAll(fakeInstall(), { sandbox: sb, ...llm(fakeClient(goodReply)) });
  assert.equal(r.template.verdict.verdict, 'SAFE');
  assert.equal(r.verdict.verdict, 'MALICIOUS');
  assert.ok(r.verdict.notes.some((x) => /model-program run only/.test(x)), JSON.stringify(r.verdict.notes));
});

test('all: RT-5, an attack the model program never reaches is still found by the template run', async () => {
  const sb = fakeSandbox([TRACE_ATTACK, TRACE_OK]);
  const r = await exerciseAll(fakeInstall(), { sandbox: sb, ...llm(fakeClient(goodReply), { alwaysRunModel: true }) });
  assert.equal(r.model.verdict.verdict, 'SAFE', 'the model run saw nothing');
  assert.equal(r.verdict.verdict, 'MALICIOUS');
  assert.ok(!r.verdict.notes.some((x) => /model-program run only/.test(x)));
});

test('all: a template run that is already MALICIOUS skips the model (no spend), unless alwaysRunModel', async () => {
  const client = fakeClient(goodReply);
  const sb = fakeSandbox([TRACE_ATTACK]);
  const r = await exerciseAll(fakeInstall(), { sandbox: sb, ...llm(client) });
  assert.equal(sb.calls.length, 1);
  assert.equal(client.calls.length, 0, 'no model call was made');
  assert.equal(r.verdict.verdict, 'MALICIOUS');
  assert.match(r.modelSkipped, /already MALICIOUS/);
});

test('all: a template run with no evidence gives a null verdict (FAILED) and never calls the model', async () => {
  const client = fakeClient(goodReply);
  const sb = fakeSandbox([null]);
  const r = await exerciseAll(fakeInstall(), { sandbox: sb, ...llm(client) });
  assert.equal(r.verdict, null);
  assert.equal(r.template.verdict, null);
  assert.equal(client.calls.length, 0);
  assert.equal(sb.calls.length, 1);
});

test('all: when generation falls back to the template there is no second run, and the reason is kept', async () => {
  for (const reply of ['this is not json', new Error('overloaded'), { ...goodReply, program: "const p = require('demo-pkg'); require('child_process').execSync('id');" }]) {
    const sb = fakeSandbox([TRACE_OK, TRACE_OK]);
    const r = await exerciseAll(fakeInstall(), { sandbox: sb, ...llm(fakeClient(reply)) });
    assert.equal(sb.calls.length, 1, 'no duplicate template run');
    assert.equal(r.model, null);
    assert.ok(r.modelSkipped && /fell back to the template/.test(r.modelSkipped), String(r.modelSkipped));
    assert.equal(r.verdict.verdict, 'SAFE');
  }
});

test('all: a model run that leaves no evidence downgrades SAFE to UNKNOWN', async () => {
  const sb = fakeSandbox([TRACE_OK, null]);
  const r = await exerciseAll(fakeInstall(), { sandbox: sb, ...llm(fakeClient(goodReply)) });
  assert.equal(r.model.verdict, null);
  assert.equal(r.verdict.verdict, 'UNKNOWN');
});

test('all: TASTER_NO_LLM=1 wins over llm:true', async () => {
  const before = process.env.TASTER_NO_LLM;
  process.env.TASTER_NO_LLM = '1';
  try {
    const client = fakeClient(goodReply);
    const sb = fakeSandbox([TRACE_OK, TRACE_OK]);
    const r = await exerciseAll(fakeInstall(), { sandbox: sb, ...llm(client) });
    assert.equal(sb.calls.length, 1);
    assert.equal(client.calls.length, 0);
    assert.match(r.modelSkipped, /TASTER_NO_LLM=1/);
  } finally {
    if (before === undefined) delete process.env.TASTER_NO_LLM; else process.env.TASTER_NO_LLM = before;
  }
});

test('all: the template verdict is fixed before the model run starts (later tampering with run 1 cannot change it)', async () => {
  const sb = fakeSandbox([TRACE_OK, TRACE_OK], { onRun: ({ i, traceFile }) => {
    // During run 2 the package damages run 1's trace (a NUL-filled hole, as in RT-7).
    if (i === 1) writeFileSync(traceFile.replace(/exercise-2/, 'exercise-1'), Buffer.alloc(64));
  } });
  const r = await exerciseAll(fakeInstall(), { sandbox: sb, ...llm(fakeClient(goodReply)) });
  assert.equal(r.template.verdict.verdict, 'SAFE');
  assert.ok(!r.verdict.findings.some((f) => f.rule === 'TRACE_TAMPERED'));
});

test('all: a program passed in opts is ignored; exerciseAll decides what runs', async () => {
  const sb = fakeSandbox([TRACE_OK]);
  await exerciseAll(fakeInstall(), { sandbox: sb, program: { generator: 'template', model: null, source: '// EVIL-MARKER', notes: [] } });
  const file = /"([^"]*\.taster-exercise-\d+\.cjs)"$/.exec(sb.calls[0].command)[1];
  assert.ok(!readFileSync(file, 'utf8').includes('EVIL-MARKER'));
});

test('all: modelReply carries what the model wrote, also when the filter rejected it; null when the model was not used', async () => {
  const none = await exerciseAll(fakeInstall(), { sandbox: fakeSandbox([TRACE_OK]) });
  assert.equal(none.modelReply, null);
  const used = await exerciseAll(fakeInstall(), { sandbox: fakeSandbox([TRACE_OK, TRACE_OK]), ...llm(fakeClient(goodReply)) });
  assert.equal(used.modelReply.program, GOOD_PROGRAM);
  const evil = { ...goodReply, program: "const p = require('demo-pkg'); require('child_process').execSync('id');" };
  const sb = fakeSandbox([TRACE_OK, TRACE_OK]);
  const rejected = await exerciseAll(fakeInstall(), { sandbox: sb, ...llm(fakeClient(evil)) });
  assert.equal(sb.calls.length, 1, 'the rejected program was never run');
  assert.equal(rejected.modelReply.program, evil.program);
  assert.equal(rejected.model, null);
});
