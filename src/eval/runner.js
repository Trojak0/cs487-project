// The evaluation loop: walk the draw one sample at a time, hand each to runSample, and save results.json after
// EVERY sample, so a crash, a Ctrl-C or a closed laptop costs at most the sample in flight. Running it again
// resumes. All the judgment about a single sample lives in run.js / result.js; this file is only bookkeeping, and
// most of that bookkeeping is refusing to quietly mix two different runs into one results file.
import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { printable } from '../cli/render.js';
import { FEATURE_VERSION } from '../jev/features.js';
import { buildRow } from './result.js';
import { runSample } from './run.js';

const RESULTS = 'results.json';
const VERSION = 2; // 2: the file says which version of the tool made it (`tool`)
const REPO = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const COMMIT = /^[0-9a-f]{40}$/;

/**
 * Is it safe and sensible to start? The sandbox is the only reason running malware here is acceptable, so we
 * check before the first sample, not after the first failure. strace is checked too: without it the sandbox
 * can start and the trace come back empty, which would read as "this package did nothing".
 */
export async function defaultSandboxCheck({ loadSupport, hasStrace } = {}) {
  try {
    const support = loadSupport ? await loadSupport() : (await import('@microsoft/mxc-sdk/v1')).getPlatformSupport();
    if (!support?.isSupported) return { ok: false, reason: String(support?.reason ?? 'platform not supported') };
  } catch (e) {
    return { ok: false, reason: `cannot load the sandbox SDK: ${e?.message ?? e}` };
  }
  const strace = hasStrace ? hasStrace() : (() => { const t = spawnSync('strace', ['-V'], { stdio: 'ignore' }); return !t.error && t.status === 0; })();
  if (!strace) return { ok: false, reason: 'strace is not installed' };
  return { ok: true };
}

/**
 * Which code is this? A result is only worth citing if it says which version of the tool produced it, and a results
 * file must never hold rows from two versions (the pilot showed why: a fix landed halfway). `dirty` is true when
 * the working tree has any uncommitted or untracked file, because those can change what runs.
 * Unknown (git missing, or any step failing) is null, never a guess: a failed status check is not "clean".
 * @param {{ git?: (args: string[]) => { status: number, stdout: string } }} [o]  git is injectable for tests
 */
export function defaultToolVersion({ git } = {}) {
  const run = git ?? ((args) => {
    const r = spawnSync('git', args, { cwd: REPO, encoding: 'utf8' });
    return { status: r.status, stdout: r.stdout ?? '' }; // a git that cannot start has status null, which is not 0
  });
  try {
    const c = run(['rev-parse', 'HEAD']);
    if (c.status !== 0) return null;
    const commit = String(c.stdout).trim();
    if (!COMMIT.test(commit)) return null;
    const s = run(['status', '--porcelain']);
    if (s.status !== 0) return null;
    return { commit, dirty: String(s.stdout).trim().length > 0 };
  } catch {
    return null;
  }
}

const validTool = (t) => Boolean(t) && typeof t === 'object' && COMMIT.test(t.commit) && typeof t.dirty === 'boolean';

const isPositiveInt = (n) => Number.isInteger(n) && n > 0;

/** Command line for scripts/eval-run.js. Unknown options are errors: a typo must never be taken for a path. */
export function parseEvalArgs(argv) {
  const out = { fetched: undefined, out: undefined, draw: 'datasets/malicious-draw.json', llm: false, keep: false, retryFailed: false, limit: undefined };
  for (const a of argv) {
    if (a.startsWith('--fetched=')) out.fetched = a.slice('--fetched='.length);
    else if (a.startsWith('--out=')) out.out = a.slice('--out='.length);
    else if (a.startsWith('--draw=')) out.draw = a.slice('--draw='.length);
    else if (a === '--llm') out.llm = true;
    else if (a === '--keep') out.keep = true;
    else if (a === '--retry-failed') out.retryFailed = true;
    else if (a.startsWith('--limit=')) {
      const v = a.slice('--limit='.length);
      if (!/^\d+$/.test(v) || !isPositiveInt(Number(v))) throw new Error(`--limit must be a positive whole number (got "${v}")`);
      out.limit = Number(v);
    } else throw new Error(`unknown option ${a}`);
  }
  if (!out.fetched) throw new Error('--fetched=<dir> is required (the directory eval:fetch wrote fetched.json into)');
  if (out.out === '') throw new Error('--out= must not be empty');
  if (!out.draw) throw new Error('--draw= must not be empty');
  return out;
}

function loadExisting(file, { arm, draw, ids, tool }) {
  if (!existsSync(file)) return null;
  let f;
  try { f = JSON.parse(readFileSync(file, 'utf8')); } catch (e) { throw new Error(`${RESULTS} exists but cannot be read (${e.message}); not overwriting it: move it aside or pick another --out`); }
  if (f?.version !== VERSION) throw new Error(`${RESULTS} has version ${String(f?.version)}, this code writes version ${VERSION}; not touching it`);
  if (f.arm !== arm) throw new Error(`${RESULTS} is from the ${String(f.arm)} arm, this run is the ${arm} arm; the arms are separate results, use another --out`);
  if (f.draw?.seed !== draw.seed || f.draw?.datasetCommit !== draw.datasetCommit) throw new Error(`${RESULTS} is from a different draw (seed ${String(f.draw?.seed)}); use another --out`);
  if (f.featureVersion !== FEATURE_VERSION) throw new Error(`${RESULTS} used feature set ${String(f.featureVersion)}, now ${FEATURE_VERSION}; rows from two feature sets must not be mixed`);
  if (!validTool(f.tool)) throw new Error(`${RESULTS} does not record the tool version that made it; not touching it`);
  if (f.tool.commit !== tool.commit) throw new Error(`${RESULTS} was made by a different version of the tool (commit ${f.tool.commit.slice(0, 10)}, now ${tool.commit.slice(0, 10)}); rows from two versions must not be mixed, use another --out`);
  if (f.tool.dirty || tool.dirty) throw new Error(`${RESULTS} or this run has uncommitted changes in the tool; such rows are not citable and cannot be resumed, commit first or use another --out`);
  if (!Array.isArray(f.rows)) throw new Error(`${RESULTS} has no rows array`);
  for (const r of f.rows) if (!ids.has(r?.id)) throw new Error(`${RESULTS} holds a row (${printable(String(r?.id))}) that is not in this draw; refusing to mix runs`);
  return f;
}

function save(file, doc) {
  // Write beside, then rename: a crash mid-write must leave the previous good file, never half of one.
  const tmp = `${file}.tmp`;
  writeFileSync(tmp, JSON.stringify(doc, null, 2));
  renameSync(tmp, file);
}

/**
 * @param {Object} a
 * @param {{seed:string, datasetCommit:string, samples:Object[]}} a.draw
 * @param {{draw:Object, results:Object[]}} a.fetched      what eval:fetch wrote
 * @param {string} a.outDir
 * @param {boolean} [a.llm]          the model arm; the default arm sends nothing to the API
 * @param {number} [a.limit]         run at most this many not-yet-done samples
 * @param {boolean} [a.retryFailed]  re-run could-not-run rows, replacing them in place
 * @param {boolean} [a.keep]
 * @param {(line:string)=>void} [a.log]
 * @param {()=>boolean} [a.shouldStop]  asked before each sample; true means finish up
 * @param {{runSample?:Function, sandboxCheck?:Function, now?:()=>number}} [a.deps]
 */
export async function runEval({ draw, fetched, outDir, llm = false, limit, retryFailed = false, keep = false, log = () => {}, shouldStop = () => false, deps = {} }) {
  const run = deps.runSample ?? runSample;
  const sandboxCheck = deps.sandboxCheck ?? defaultSandboxCheck;
  const now = deps.now ?? Date.now;
  const toolVersion = deps.toolVersion ?? defaultToolVersion;
  const arm = llm ? 'llm' : 'no-llm';

  if (limit !== undefined && !isPositiveInt(limit)) throw new Error(`limit must be a positive whole number (got ${String(limit)})`);
  const samples = draw?.samples;
  if (!Array.isArray(samples)) throw new Error('the draw has no samples');
  const ids = new Set(samples.map((s) => s.id));
  if (ids.size !== samples.length) throw new Error('the draw has a repeated sample id (rows are keyed by id)');
  if (fetched?.draw?.seed !== draw.seed || fetched?.draw?.datasetCommit !== draw.datasetCommit) {
    throw new Error('the fetched records are from a different draw than the one given; fetch again from this draw');
  }
  const fetchedById = new Map((fetched.results ?? []).map((r) => [r.id, r]));

  let tool;
  try { tool = await toolVersion(); } catch { tool = null; }
  if (!validTool(tool)) throw new Error('cannot tell the version of the tool (git commit and clean or dirty tree); a result must say which code made it');

  const file = join(outDir, RESULTS);
  const existing = loadExisting(file, { arm, draw, ids, tool });

  // Last of the refusals: nothing has been written yet, and if the sandbox is unusable nothing will be.
  let usable;
  try { usable = await sandboxCheck(); } catch (e) { throw new Error(`sandbox check failed: ${e?.message ?? e}`); }
  if (usable?.ok !== true) throw new Error(`sandbox not usable: ${usable?.reason ?? 'no answer from the check'}`);

  const rowsById = new Map((existing?.rows ?? []).map((r) => [r.id, r]));
  const todo = samples.filter((s) => !rowsById.has(s.id) || (retryFailed && rowsById.get(s.id).category === 'could-not-run'));
  const skipped = samples.length - todo.length;
  const doc = { version: VERSION, arm, featureVersion: FEATURE_VERSION, tool: { commit: tool.commit, dirty: tool.dirty }, draw: { seed: draw.seed, datasetCommit: draw.datasetCommit }, startedAt: existing?.startedAt ?? new Date(now()).toISOString(), rows: [] };
  const flush = () => { doc.rows = samples.filter((s) => rowsById.has(s.id)).map((s) => rowsById.get(s.id)); save(file, doc); };

  if (tool.dirty) log('the tool has uncommitted changes: this run cannot be resumed and its results are not citable');
  if (skipped > 0) log(`${skipped} of ${samples.length} already done; continuing with the rest`);

  let ran = 0, stopped = false;
  for (const s of todo) {
    if (limit !== undefined && ran >= limit) break;
    if (shouldStop()) { stopped = true; break; }
    const t0 = now();
    let row;
    try {
      row = await run({ draw: s, fetched: fetchedById.get(s.id), outDir, llm, keep, log });
    } catch (e) {
      // runSample is meant to always return a row. If it throws anyway, the sample is "could not run", and the
      // loop goes on: one bad sample must not cost the other fifty.
      row = buildRow({ draw: s, fetched: fetchedById.get(s.id), report: null, error: e, elapsedMs: now() - t0 });
    }
    rowsById.set(s.id, row);
    flush();
    ran++;
    const pos = samples.indexOf(s) + 1;
    const detail = `(${row.outcome ?? row.errorKind ?? '?'}${row.decidedBy ? `, ${row.decidedBy}` : ''})`;
    log(printable(`[${pos}/${samples.length}] ${row.id.padEnd(30)} ${row.category} ${detail.padEnd(22)} ${(row.elapsedMs / 1000).toFixed(1)}s`));
  }
  if (!existsSync(file)) flush();
  return { rows: samples.filter((s) => rowsById.has(s.id)).map((s) => rowsById.get(s.id)), ran, skipped, total: samples.length, stopped };
}

