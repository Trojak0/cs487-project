// Two small rules of the pipeline: which packages get model-written claims (cost and latency control), and
// how many model calls run at once.
import assert from 'node:assert/strict';
import test from 'node:test';
import { pool, wantsLlmClaims } from '../src/pipeline/policy.js';

test('claims policy: the model reads direct dependencies and packages whose install script ran; the rest are static', () => {
  assert.equal(wantsLlmClaims({ direct: true, scriptRan: false }), true);
  assert.equal(wantsLlmClaims({ direct: false, scriptRan: true }), true);
  assert.equal(wantsLlmClaims({ direct: true, scriptRan: true }), true);
  assert.equal(wantsLlmClaims({ direct: false, scriptRan: false }), false);
});

test('claims policy: --deep gives every package the model; --no-llm gives none, deep or not', () => {
  assert.equal(wantsLlmClaims({ direct: false, scriptRan: false }, { deep: true }), true);
  for (const f of [{ direct: true, scriptRan: true }, { direct: false, scriptRan: false }]) {
    assert.equal(wantsLlmClaims(f, { llm: false }), false);
    assert.equal(wantsLlmClaims(f, { llm: false, deep: true }), false);
  }
});

test('pool: never more than n in flight, every item done once, results in input order', async () => {
  let inFlight = 0, peak = 0;
  const seen = [];
  const out = await pool([5, 1, 4, 2, 3, 0], 2, async (x, i) => {
    inFlight++; peak = Math.max(peak, inFlight);
    await new Promise((r) => setTimeout(r, x * 3));
    inFlight--; seen.push(i);
    return x * 10;
  });
  assert.deepEqual(out, [50, 10, 40, 20, 30, 0]);
  assert.equal(peak, 2);
  assert.deepEqual([...seen].sort(), [0, 1, 2, 3, 4, 5]);
});

test('pool: n = 1 is sequential; n larger than the list and an empty list are fine', async () => {
  let inFlight = 0, peak = 0;
  await pool([1, 2, 3], 1, async () => { inFlight++; peak = Math.max(peak, inFlight); await new Promise((r) => setTimeout(r, 2)); inFlight--; });
  assert.equal(peak, 1);
  assert.deepEqual(await pool([1, 2], 10, async (x) => x), [1, 2]);
  assert.deepEqual(await pool([], 4, async (x) => x), []);
});

test('pool: gives the callback the item and its index; a throw rejects the pool (callers catch their own errors)', async () => {
  assert.deepEqual(await pool(['a', 'b'], 2, async (x, i) => `${x}${i}`), ['a0', 'b1']);
  await assert.rejects(pool([1, 2], 2, async () => { throw new Error('boom'); }), /boom/);
});

test('pool: a concurrency below 1 still makes progress (treated as 1), never hangs', async () => {
  assert.deepEqual(await pool([1, 2, 3], 0, async (x) => x), [1, 2, 3]);
  assert.deepEqual(await pool([1, 2], -3, async (x) => x), [1, 2]);
});
