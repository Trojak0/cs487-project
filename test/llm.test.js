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
