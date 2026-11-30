// src/llm/claude.js: the spend cap. Never calls the live API (only pure helpers are exercised).
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { budgetUsd, costUsd, spentUsd } from '../src/llm/claude.js';

test('budget: a malformed TASTER_LLM_BUDGET_USD never removes the cap', () => {
  // Number('abc') is NaN and `spent >= NaN` is always false: a typo in the variable silently meant no cap.
  assert.equal(budgetUsd(undefined), 3);
  assert.equal(budgetUsd('0.5'), 0.5);
  assert.equal(budgetUsd('0'), 0, 'zero is a valid cap: no live calls');
  for (const bad of ['abc', '', ' ', 'Infinity', '-1', '1e400']) assert.equal(budgetUsd(bad), 3, `"${bad}"`);
});

test('ledger: spend is summed, broken lines and non-numeric usd are skipped', () => {
  const ledger = join(mkdtempSync(join(tmpdir(), 'taster-test-ledger-')), 'l.jsonl');
  writeFileSync(ledger, '{"usd":0.25}\nnot json\n{"usd":"9"}\n{"usd":0.5}\n{}\n');
  assert.equal(spentUsd(ledger), 0.75);
  assert.equal(spentUsd(join(tmpdir(), 'taster-no-such-ledger.jsonl')), 0);
});

test('cost: Haiku 5.5 prices, the long-prompt tier above 100K input tokens', () => {
  const near = (a, b) => assert.ok(Math.abs(a - b) < 1e-12, `${a} != ${b}`);
  near(costUsd('claude-haiku-5-5', { input_tokens: 100_000, output_tokens: 100_000 }), 0.06); // $0.10 / $0.50
  near(costUsd('claude-haiku-5-5', { input_tokens: 200_000, output_tokens: 100_000 }), 0.35); // $0.50 / $2.50
  near(costUsd('some-unknown-model', { input_tokens: 1e6, output_tokens: 0 }), 4, 'unknown models are priced high (Opus)');
});

// ---- callJson() itself, with a fake client (no network, no key) ---------------------------------------------
// An injected client replaces ONLY the network call. The budget check and the ledger write still run, against
// a ledger path the test supplies: otherwise the cap could not be tested, and the rule it enforces would be the
// one rule here nothing pins.
import { readFileSync } from 'node:fs';
import { callJson, DEFAULT_MODEL } from '../src/llm/claude.js';

const SCHEMA = { type: 'object', properties: { ok: { type: 'boolean' } }, required: ['ok'], additionalProperties: false };
const tmpLedger = () => join(mkdtempSync(join(tmpdir(), 'taster-test-ledger-')), 'ledger.jsonl');
const ledgerLines = (path) => readFileSync(path, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l));
function fakeClient(response) {
  const calls = [];
  return {
    calls,
    messages: { create: async (body, opts) => { calls.push({ body, opts }); return response; } },
  };
}
const OK_RESPONSE = { content: [{ type: 'text', text: '{"ok":true}' }], usage: { input_tokens: 1000, output_tokens: 200 }, stop_reason: 'end_turn' };
const ask = (client, ledger, extra = {}) => callJson({ purpose: 'test', system: 'SYS', user: 'USER', schema: SCHEMA, client, ledger, ...extra });

test('callJson: the model gets text and a schema and NO tools, whatever the package text says', async () => {
  const client = fakeClient(OK_RESPONSE);
  const res = await ask(client, tmpLedger());
  assert.deepEqual(res.data, { ok: true });
  const { body } = client.calls[0];
  assert.ok(!('tools' in body) && !('tool_choice' in body), 'a request with tools would let injected text act');
  assert.equal(body.model, DEFAULT_MODEL);
  assert.equal(body.system, 'SYS');
  assert.deepEqual(body.messages, [{ role: 'user', content: 'USER' }]);
  assert.deepEqual(body.output_config.format, { type: 'json_schema', schema: SCHEMA });
});

test('callJson: every call has a timeout, so a hung request cannot freeze a check', async () => {
  const client = fakeClient(OK_RESPONSE);
  await ask(client, tmpLedger());
  assert.equal(client.calls[0].opts.timeout, 60_000);
  await ask(client, tmpLedger(), { timeoutMs: 5_000 });
  assert.equal(client.calls[1].opts.timeout, 5_000);
});

test('callJson: the cost is computed and written to the ledger, even with an injected client', async () => {
  const ledger = tmpLedger();
  const res = await ask(fakeClient(OK_RESPONSE), ledger);
  assert.ok(Math.abs(res.usd - 0.0002) < 1e-12);
  const lines = ledgerLines(ledger);
  assert.equal(lines.length, 1);
  assert.equal(lines[0].purpose, 'test');
  assert.equal(lines[0].model, DEFAULT_MODEL);
  assert.ok(Math.abs(lines[0].usd - 0.0002) < 1e-12);
  assert.ok(Math.abs(spentUsd(ledger) - 0.0002) < 1e-12);
});

test('callJson: an exhausted budget stops the call before it is made', async () => {
  const ledger = tmpLedger();
  writeFileSync(ledger, '{"usd":3.5}\n');
  const client = fakeClient(OK_RESPONSE);
  await assert.rejects(ask(client, ledger), /budget exhausted/);
  assert.equal(client.calls.length, 0, 'the model was never called');
  assert.equal(ledgerLines(ledger).length, 1, 'nothing was spent');
});

test('callJson: a refusal, a cut-off and non-JSON text each throw, and the spend is still recorded', async () => {
  const cases = [
    [{ ...OK_RESPONSE, stop_reason: 'refusal', stop_details: { category: 'cyber' } }, /refused \(cyber\)/],
    [{ ...OK_RESPONSE, stop_reason: 'max_tokens' }, /cut off/],
    [{ ...OK_RESPONSE, content: [{ type: 'text', text: 'sure, here you go' }] }, /not JSON/],
  ];
  for (const [response, pattern] of cases) {
    const ledger = tmpLedger();
    await assert.rejects(ask(fakeClient(response), ledger), pattern);
    assert.equal(ledgerLines(ledger).length, 1, `${pattern}: the tokens were paid for, so the ledger counts them`);
  }
});
