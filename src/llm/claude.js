// The one place TASTER talks to Claude. Every LLM stage (claims, test-program generation) goes through
// callJson(), so the safety rules live in one spot:
//   - No tools. The model gets text in and returns JSON out; it cannot touch the system, whatever a hostile
//     README tells it to do. (Prompt injection can still corrupt the JSON, which is why callers validate it
//     and treat it as the package's own claims, never as a verdict.)
//   - Structured output: the response is constrained to a JSON schema, then parsed and returned for the
//     caller's own validation.
//   - A spend ledger with a hard cap, so an unattended run cannot burn the credit.
//   - The key comes from the environment or the repo's .env (gitignored). It is never logged.
//
// Default model: claude-haiku-5-5. The proposal asks for low-cost, low-latency models; override with TASTER_MODEL.
import { appendFileSync, existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const REPO = fileURLToPath(new URL('../../', import.meta.url));
// In a git worktree, .git is a file pointing into the main checkout's .git/worktrees/<name>. The key (.env,
// gitignored) and the spend ledger live in the MAIN checkout, so every worktree shares one key and one cap.
function mainCheckout(dir) {
  try {
    const dotgit = readFileSync(join(dir, '.git'), 'utf8');
    const m = /^gitdir:\s*(.+?)[\\/]\.git[\\/]worktrees[\\/]/m.exec(dotgit);
    if (m) return m[1];
  } catch { /* .git is a directory (main checkout) or missing */ }
  return dir;
}
const HOME_REPO = mainCheckout(REPO);
export const DEFAULT_MODEL = 'claude-haiku-5-5';
const LEDGER = join(HOME_REPO, '.taster-llm-usage.jsonl'); // gitignored
// $/1M tokens (input, output). Haiku 5.5 prompts up to 100K tokens; beyond that the price is 5x, so we
// estimate conservatively with the higher tier when the input is large.
const PRICES = {
  'claude-haiku-5-5': { in: 0.10, out: 0.50, inLong: 0.50, outLong: 2.50 },
  'claude-sonnet-5-5': { in: 2.00, out: 10.00 },
  'claude-opus-5-5': { in: 4.00, out: 20.00 },
};
// A request that has not answered in a minute is dead for our purposes. The SDK default is ten minutes, which
// would freeze a whole `taster check` (and a live demo) on one hung call.
export const DEFAULT_TIMEOUT_MS = 60_000;
const DEFAULT_BUDGET_USD = 3.0; // Adam's credit is $5; keep $2 untouched // total across all runs recorded in the ledger; raise with TASTER_LLM_BUDGET_USD

/**
 * The cap in dollars, from TASTER_LLM_BUDGET_USD. Anything that is not a finite number >= 0 gives the default:
 * Number('abc') is NaN and `spent >= NaN` is always false, so a typo used to mean no cap at all.
 */
export function budgetUsd(raw = process.env.TASTER_LLM_BUDGET_USD) {
  const n = typeof raw === 'string' && raw.trim() !== '' ? Number(raw) : NaN;
  return Number.isFinite(n) && n >= 0 ? n : DEFAULT_BUDGET_USD;
}

let envLoaded = false;
function loadEnv() {
  if (envLoaded) return;
  envLoaded = true;
  const file = join(HOME_REPO, '.env');
  if (!process.env.ANTHROPIC_API_KEY && existsSync(file)) {
    try { process.loadEnvFile(file); } catch { /* malformed .env: treat as no key */ }
  }
}

/** Is a live model available? False means callers must use their deterministic path. */
export function llmAvailable() {
  loadEnv();
  if (process.env.TASTER_NO_LLM === '1') return false;
  return Boolean(process.env.ANTHROPIC_API_KEY);
}

export function costUsd(model, usage) {
  const p = PRICES[model] ?? PRICES['claude-opus-5-5'];
  const long = p.inLong && (usage.input_tokens ?? 0) > 100_000;
  const pin = long ? p.inLong : p.in, pout = long ? p.outLong : p.out;
  return ((usage.input_tokens ?? 0) * pin + (usage.output_tokens ?? 0) * pout) / 1e6;
}

/** Total spend recorded so far (all runs, all branches sharing this checkout's ledger). */
export function spentUsd(ledger = LEDGER) {
  if (!existsSync(ledger)) return 0;
  return readFileSync(ledger, 'utf8').split('\n').filter(Boolean)
    .reduce((sum, line) => {
      // A non-numeric usd would turn the sum into a string ("0.1" + ...) or NaN, and NaN >= budget is false.
      try { const usd = JSON.parse(line)?.usd; return typeof usd === 'number' && Number.isFinite(usd) ? sum + usd : sum; } catch { return sum; }
    }, 0);
}

let clientPromise = null;
async function getClient() {
  loadEnv();
  if (!clientPromise) clientPromise = import('@anthropic-ai/sdk').then(({ default: Anthropic }) => new Anthropic());
  return clientPromise;
}

/**
 * One structured-output call. Returns the parsed JSON plus metadata; throws on API errors, refusals,
 * truncation, or the budget being exhausted (callers fall back to their deterministic path).
 *
 * @param {{ purpose: string, system: string, user: string, schema: Object, maxTokens?: number,
 *           model?: string, effort?: 'low'|'medium'|'high', timeoutMs?: number, client?: any, ledger?: string }} req
 *        `client` lets tests replace the network call and nothing else: the budget check and the ledger write
 *        always run (tests pass their own `ledger`). `purpose` labels the ledger line.
 * @returns {Promise<{ data: any, model: string, usage: Object, usd: number, ms: number }>}
 */
export async function callJson(req) {
  const model = req.model ?? process.env.TASTER_MODEL ?? DEFAULT_MODEL;
  const ledger = req.ledger ?? LEDGER;
  const budget = budgetUsd();
  if (spentUsd(ledger) >= budget) {
    throw new Error(`LLM budget exhausted ($${spentUsd(ledger).toFixed(4)} of $${budget}); using the offline path`);
  }
  const client = req.client ?? (await getClient());
  const started = Date.now();
  const response = await client.messages.create({
    model,
    max_tokens: req.maxTokens ?? 8000,
    system: req.system,
    messages: [{ role: 'user', content: req.user }],
    output_config: { effort: req.effort ?? 'low', format: { type: 'json_schema', schema: req.schema } },
  }, { timeout: req.timeoutMs ?? DEFAULT_TIMEOUT_MS });
  const ms = Date.now() - started;
  const usage = response.usage ?? {};
  const usd = costUsd(model, usage);
  // Written before the stop_reason checks below: a refused or cut-off call was still paid for.
  appendFileSync(ledger, JSON.stringify({ at: new Date().toISOString(), purpose: req.purpose, model, input: usage.input_tokens, output: usage.output_tokens, usd, ms }) + '\n');
  if (response.stop_reason === 'refusal') throw new Error(`model refused (${response.stop_details?.category ?? 'no category'})`);
  if (response.stop_reason === 'max_tokens') throw new Error('model output was cut off (max_tokens)');
  const text = (response.content ?? []).filter((b) => b.type === 'text').map((b) => b.text).join('');
  let data;
  try { data = JSON.parse(text); } catch { throw new Error('model returned text that is not JSON'); }
  return { data, model, usage, usd, ms };
}
