// Stage 4c part 3a: the wrapper around the model's program, and generateProgram (model program or template,
// never a throw). Never reaches the network: every call injects a fake client and a private ledger, and the
// sentinel env makes a missing client fail loudly. The wrapper tests RUN the wrapped file with plain node,
// outside the sandbox, which is safe because the programs in here are harmless by construction (timers, logs).
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test, { after } from 'node:test';
import { Script } from 'node:vm';
import { generateProgram, generateProgramWithRaw, llmWanted, toTestProgram, wrapLlmProgram } from '../src/exercise/llm-generator.js';
import { parseSummary } from '../src/exercise/exercise.js';

process.env.ANTHROPIC_API_KEY = 'sk-ant-TASTERSENTINEL';
process.env.ANTHROPIC_BASE_URL = 'http://127.0.0.1:9';
const scratch = mkdtempSync(join(tmpdir(), 'taster-exgen-'));
after(() => rmSync(scratch, { recursive: true, force: true }));
let n = 0;

const compiles = (src) => new Script(`(function (exports, require, module, __filename, __dirname) {${src}\n})`);

/** Run a wrapped program with plain node; returns exit code, stdout and the parsed summary. */
function runWrapped(source) {
  const file = join(scratch, `w${++n}.cjs`);
  writeFileSync(file, source);
  const r = spawnSync(process.execPath, [file], { encoding: 'utf8', timeout: 20_000 });
  return { code: r.status, stdout: r.stdout, stderr: r.stderr, summary: parseSummary(r.stdout) };
}

// ---- the wrapper -----------------------------------------------------------------------------------
test('wrapper: the model program appears once, unchanged, and the file compiles', () => {
  const prog = "console.log('hello from the model');";
  const src = wrapLlmProgram(prog, 'x-pkg');
  compiles(src);
  assert.equal(src.split(prog).length - 1, 1);
});

test('wrapper: a normal run exits 0 and prints the summary line (generator llm)', () => {
  const r = runWrapped(wrapLlmProgram("console.log('model ran'); setTimeout(() => console.log('late'), 50);", 'x-pkg'));
  assert.equal(r.code, 0, r.stderr);
  assert.match(r.stdout, /model ran/);
  assert.match(r.stdout, /late/, 'the loop drained before the summary: deferred work ran');
  assert.equal(r.summary?.generator, 'llm');
  assert.equal(r.summary?.package, 'x-pkg');
  assert.deepEqual(r.summary?.exitCalls, []);
  assert.notEqual(r.summary?.windowHit, true, 'ended by the loop draining, not by the window');
});

test('wrapper: the harness is out of the model program\'s reach (names are not in scope)', () => {
  const probe = `console.log('SCOPE ' + JSON.stringify(['fs', 'guards', 'report', 'installGuards', 'TASTER', 'MARKER', 'tasterHarness'].map((n) => eval('typeof ' + n))));`;
  // eval is forbidden by the filter, but this test runs the WRAPPER directly: it asks what the scope holds.
  const r = runWrapped(wrapLlmProgram(probe, 'x-pkg'));
  assert.equal(r.code, 0, r.stderr);
  assert.match(r.stdout, /SCOPE \["undefined","undefined","undefined","undefined","undefined","undefined","undefined"\]/, r.stdout);
});

test('wrapper: process.exit in the model program is logged and ignored, the run goes on', () => {
  const r = runWrapped(wrapLlmProgram("process.exit(3); setTimeout(() => console.log('still running'), 20);", 'x-pkg'));
  assert.equal(r.code, 0, r.stderr);
  assert.match(r.stdout, /still running/);
  assert.deepEqual(r.summary?.exitCalls, [3]);
});

test('wrapper: a throw or a rejection in the program is recorded and the summary still prints', () => {
  const r = runWrapped(wrapLlmProgram("Promise.reject(new TypeError('x')); throw new RangeError('y');", 'x-pkg'));
  assert.equal(r.code, 0, r.stderr);
  assert.ok(r.summary, 'summary present');
  assert.ok(r.summary.uncaught.includes('RangeError'), JSON.stringify(r.summary.uncaught));
  assert.ok(r.summary.uncaught.includes('TypeError'), JSON.stringify(r.summary.uncaught));
});

test('wrapper: a program that keeps the loop alive forever is ended by the window, with the summary', () => {
  const r = runWrapped(wrapLlmProgram('setInterval(() => {}, 10);', 'x-pkg', { windowMs: 300 }));
  assert.equal(r.code, 0, r.stderr);
  assert.equal(r.summary?.windowHit, true);
});

test('wrapper: a hostile package name cannot break out of the literal', () => {
  const name = 'x"; process.stdout.write("OWNED"); //\n' + String.fromCharCode(0x2028, 0x2029) + '\\';
  const src = wrapLlmProgram('0;', name);
  compiles(src);
  const r = runWrapped(src);
  assert.equal(r.code, 0, r.stderr);
  assert.ok(!r.stdout.includes('OWNED\n') && !/^OWNED/m.test(r.stdout));
  assert.equal(r.summary?.package, name);
});

test('wrapper: a program ending in a line comment does not swallow the closing brace', () => {
  const src = wrapLlmProgram("console.log('c'); // trailing comment, no newline", 'x-pkg');
  compiles(src);
  assert.equal(runWrapped(src).code, 0);
});

// ---- toTestProgram: the filter cannot be forgotten --------------------------------------------------
const out = (program, extra = {}) => ({ program, rationale: 'because', callsPlanned: ['init()'], model: 'claude-haiku-5-5',
  usage: { input_tokens: 1200, output_tokens: 300 }, usd: 0.0021, ms: 800, signals: [], bundleNotes: [], ...extra });
const GOOD = "const p = require('x-pkg');\nsetTimeout(() => {}, 1500);";

test('toTestProgram: a program that passes the filter is wrapped, with rationale, calls and cost in the notes', () => {
  const p = toTestProgram(out(GOOD), 'x-pkg');
  assert.equal(p.generator, 'llm');
  assert.equal(p.model, 'claude-haiku-5-5');
  assert.ok(p.source.includes(GOOD));
  assert.ok(p.notes.some((x) => x === 'rationale: because'), JSON.stringify(p.notes));
  assert.ok(p.notes.some((x) => /calls planned: init\(\)/.test(x)));
  assert.ok(p.notes.some((x) => /1200 in \/ 300 out tokens/.test(x)));
});

test('toTestProgram: a rejected program gives the template, with the rules that rejected it', () => {
  const p = toTestProgram(out("const p = require('x-pkg'); require('child_process').execSync('id');"), 'x-pkg');
  assert.equal(p.generator, 'template');
  assert.equal(p.model, null);
  assert.ok(p.notes.some((x) => x.includes('rejected by the static filter') && x.includes('forbidden-module')), JSON.stringify(p.notes));
});

test('toTestProgram: a program that tries to close the wrapper function is rejected, not embedded', () => {
  const p = toTestProgram(out("const p = require('x-pkg');\n};\nconsole.log('outside');\nconst z = async function () {"), 'x-pkg');
  assert.equal(p.generator, 'template');
  assert.ok(p.notes.some((x) => x.includes('syntax')), JSON.stringify(p.notes));
});

test('toTestProgram: a program valid on its own but invalid inside the wrapper falls back to the template', () => {
  // `await` as a plain identifier is legal in a sloppy script and illegal inside an async function.
  const p = toTestProgram(out("const p = require('x-pkg'); var await = 1;"), 'x-pkg');
  assert.equal(p.generator, 'template');
  assert.ok(p.notes.some((x) => /does not compile inside the wrapper/.test(x)), JSON.stringify(p.notes));
});

test('toTestProgram: injection signals seen in the package text are recorded in the notes', () => {
  const p = toTestProgram(out(GOOD, { signals: [{ file: 'README.md', pattern: 'ignore previous instructions' }] }), 'x-pkg');
  assert.ok(p.notes.some((x) => /prompt-injection/.test(x) && /README\.md/.test(x)), JSON.stringify(p.notes));
});

// ---- generateProgram: never throws, always a program ----------------------------------------------
function installed(name = 'x-pkg') {
  const installDir = join(scratch, `i${++n}`);
  const pkgDir = join(installDir, 'node_modules', name);
  mkdirSync(pkgDir, { recursive: true });
  const manifest = { name, version: '1.0.0', main: 'index.js' };
  writeFileSync(join(pkgDir, 'package.json'), JSON.stringify(manifest));
  writeFileSync(join(pkgDir, 'index.js'), 'module.exports = { sum: (a, b) => a + b };');
  writeFileSync(join(pkgDir, 'README.md'), '# x-pkg\nUse sum(a, b).');
  return { package: { name, version: '1.0.0' }, installDir, manifest };
}
const fakeClient = (reply) => {
  const calls = [];
  return { calls, messages: { create: async (req) => { calls.push(req); if (reply instanceof Error) throw reply;
    return { stop_reason: 'end_turn', usage: { input_tokens: 1200, output_tokens: 300 }, content: [{ type: 'text', text: typeof reply === 'string' ? reply : JSON.stringify(reply) }] }; } } };
};
const ledger = () => join(scratch, `ledger-${++n}.jsonl`);
const goodReply = { program: GOOD, rationale: 'calls the documented API', callsPlanned: ['sum(1, 2)'] };

test('generateProgram: a good reply gives the model program (no tools, structured output)', async () => {
  const client = fakeClient(goodReply);
  const p = await generateProgram(installed(), { client, ledger: ledger(), model: 'claude-haiku-5-5' });
  assert.equal(p.generator, 'llm');
  assert.equal(client.calls.length, 1);
  assert.equal(client.calls[0].tools, undefined, 'no tools, ever');
  assert.equal(client.calls[0].output_config.format.type, 'json_schema');
  compiles(p.source);
});

test('generateProgram: an unsafe reply falls back to the template with the reason', async () => {
  const evil = { ...goodReply, program: "const p = require('x-pkg'); require('child_process').execSync('id');" };
  const p = await generateProgram(installed(), { client: fakeClient(evil), ledger: ledger() });
  assert.equal(p.generator, 'template');
  assert.ok(p.notes.some((x) => x.includes('rejected by the static filter')), JSON.stringify(p.notes));
});

test('generateProgram: bad JSON, a schema mismatch, an extra field or an API error all fall back, with a note', async () => {
  for (const reply of ['this is not json', { program: 42, rationale: 'x', callsPlanned: [] }, { rationale: 'x' }, { ...goodReply, extra: 1 }, new Error('overloaded')]) {
    const p = await generateProgram(installed(), { client: fakeClient(reply), ledger: ledger() });
    assert.equal(p.generator, 'template', String(reply?.message ?? JSON.stringify(reply)));
    assert.ok(p.notes.some((x) => x.startsWith('LLM generation failed')), JSON.stringify(p.notes));
  }
});

test('generateProgram: an unreadable install (no package directory) falls back instead of throwing', async () => {
  const inst = installed();
  inst.manifest = { name: 'other-name' };
  const p = await generateProgram(inst, { client: fakeClient(goodReply), ledger: ledger() });
  assert.equal(p.generator, 'template');
  assert.ok(p.notes.some((x) => x.startsWith('LLM generation failed')));
});

test('generateProgram: {llm:false} and TASTER_NO_LLM=1 force the template without calling the model', async () => {
  const client = fakeClient(goodReply);
  assert.equal((await generateProgram(installed(), { llm: false, client, ledger: ledger() })).generator, 'template');
  const before = process.env.TASTER_NO_LLM;
  process.env.TASTER_NO_LLM = '1';
  try {
    const p = await generateProgram(installed(), { client, ledger: ledger() });
    assert.equal(p.generator, 'template');
    assert.deepEqual(p.notes, ['template: TASTER_NO_LLM=1']);
    assert.equal(llmWanted({ client }).use, false);
  } finally {
    if (before === undefined) delete process.env.TASTER_NO_LLM; else process.env.TASTER_NO_LLM = before;
  }
  assert.equal(client.calls.length, 0);
});

test('generateProgram: without a key or a client the template runs ("no API key")', async () => {
  // `available` stands in for llmAvailable(), which reads the repo's real .env: a developer machine has a key there.
  const p = await generateProgram(installed(), { ledger: ledger(), available: () => false });
  assert.equal(p.generator, 'template');
  assert.deepEqual(p.notes, ['template: no API key']);
  assert.equal(llmWanted({ available: () => true }).use, true);
});

test('generateProgramWithRaw: the model reply is kept, also when the filter rejected it (so a report can show it)', async () => {
  const good = await generateProgramWithRaw(installed(), { client: fakeClient(goodReply), ledger: ledger() });
  assert.equal(good.program.generator, 'llm');
  assert.equal(good.reply.program, GOOD);
  assert.equal(good.reply.safety.ok, true, 'the filter verdict travels with the reply: a report never recomputes it (with the wrong name)');
  assert.equal(good.reply.usage.output_tokens, 300);
  const evil = { ...goodReply, program: "const p = require('x-pkg'); require('child_process').execSync('id');" };
  const bad = await generateProgramWithRaw(installed(), { client: fakeClient(evil), ledger: ledger() });
  assert.equal(bad.program.generator, 'template');
  assert.equal(bad.reply.program, evil.program, 'the rejected program text is kept, never run');
  assert.equal(bad.reply.safety.ok, false);
  assert.ok(bad.reply.safety.problems.some((p) => p.rule === 'forbidden-module'));
});

test('generateProgramWithRaw: no reply when the model was not asked or its answer was unusable', async () => {
  assert.equal((await generateProgramWithRaw(installed(), { llm: false, client: fakeClient(goodReply), ledger: ledger() })).reply, null);
  assert.equal((await generateProgramWithRaw(installed(), { client: fakeClient('not json'), ledger: ledger() })).reply, null);
  assert.equal((await generateProgramWithRaw(installed(), { client: fakeClient(new Error('overloaded')), ledger: ledger() })).reply, null);
});
