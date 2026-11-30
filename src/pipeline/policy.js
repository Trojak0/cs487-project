// Two small rules of the pipeline.

/**
 * Which packages get model-written claims (cost and latency control). The model reads the packages whose story
 * we test hardest: the ones the developer calls (direct) and the ones that ran code on install. Static claims
 * (deterministic, free) cover the rest. --deep gives every package the model; llm:false (--no-llm, no key,
 * TASTER_NO_LLM) gives none.
 * @param {{ direct: boolean, scriptRan: boolean }} p
 * @param {{ llm?: boolean, deep?: boolean }} [opts]
 * @returns {boolean}
 */
export function wantsLlmClaims({ direct, scriptRan }, { llm = true, deep = false } = {}) {
  if (!llm) return false;
  return deep || direct || scriptRan;
}

/**
 * Run `fn` over `items` with at most `n` in flight (n < 1 counts as 1). Results keep the input order. A throw
 * rejects the pool, so callers catch their own errors: one package's failure must not stop the others.
 * @template T, R
 * @param {T[]} items @param {number} n @param {(item: T, index: number) => Promise<R>} fn
 * @returns {Promise<R[]>}
 */
export async function pool(items, n, fn) {
  const out = new Array(items.length);
  let next = 0;
  const worker = async () => { while (next < items.length) { const i = next++; out[i] = await fn(items[i], i); } };
  await Promise.all(Array.from({ length: Math.min(Math.max(1, n), items.length) }, worker));
  return out;
}
