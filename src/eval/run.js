// Run ONE sample through the real pipeline and return its EvalRow. It always returns a row: whatever goes wrong
// (no tarball, an install that dies, a stage that throws) is a could-not-run row with its reason, never a crash
// that stops the evaluation and never a quiet miss.
//
// The sample is wrapped in a tiny project (one dependency, the tarball, under a FIXED alias) and checked exactly
// like a user's project would be (`taster check`): the sample runs only inside the sandbox, via the pipeline.
// Nothing in this file executes a sample, and no package text reaches a path: the alias is ours, the report file
// name is a hash plus a sanitized id, and the only thing deleted is a scratch directory inside the temp dir.
import { createHash } from 'node:crypto';
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { isAbsolute, join, resolve, sep } from 'node:path';
import { jevJudge as realJevJudge } from '../jev/jev.js';
import { checkProject as realCheckProject } from '../pipeline/pipeline.js';
import { buildRow } from './result.js';

// The dependency key. Real names can be scoped, odd, or hostile; the alias makes the install folder, the paths and
// the generated test programs independent of them (the report still carries the sample's real manifest name).
export const SAMPLE_ALIAS = 'sample';

/** Only a path strictly INSIDE the temp directory, already normalized, may be deleted by us. */
export const isScratch = (p) => typeof p === 'string' && p !== '' && isAbsolute(p) && resolve(p) === p && p.startsWith(tmpdir() + sep);

const sha256 = (s) => createHash('sha256').update(s).digest('hex');
const safeName = (id) => String(id).replace(/[^A-Za-z0-9._-]/g, '_').replace(/\.{2,}/g, '_').slice(0, 60);

/** Save the report next to the results (the pipeline's own copy lives in scratch that we delete). Null when it cannot. */
function saveReport(outDir, id, report) {
  try {
    const dir = join(outDir, 'reports');
    mkdirSync(dir, { recursive: true });
    const file = join(dir, `${sha256(String(id)).slice(0, 12)}-${safeName(id)}.json`);
    writeFileSync(file, JSON.stringify(report, null, 2));
    return file;
  } catch {
    return null;
  }
}

const removeQuietly = (p) => { try { rmSync(p, { recursive: true, force: true }); } catch { /* best effort: scratch in the temp dir */ } };

/**
 * @param {Object} a
 * @param {Object} a.draw       the sample's row from the draw
 * @param {Object} a.fetched    its fetch record
 * @param {string} a.outDir     where reports/ goes
 * @param {boolean} [a.llm]     false (default): static claims and template programs only
 * @param {boolean} [a.keep]    keep the scratch directories (they hold the sample; say where)
 * @param {any} [a.sandbox]     stand-in for the MXC SDK (tests only)
 * @param {(line: string) => void} [a.log]
 * @param {{ checkProject?: Function, jevJudge?: Function, now?: () => number }} [a.deps]  tests only
 * @returns {Promise<import('./types.js').EvalRow>}
 */
export async function runSample({ draw, fetched, outDir, llm = false, keep = false, sandbox, log, deps = {} }) {
  // No tarball, nothing to run: no directories, no pipeline.
  if (fetched?.status !== 'ok') return buildRow({ draw, fetched, report: null, elapsedMs: 0 });

  const now = deps.now ?? Date.now;
  const check = deps.checkProject ?? realCheckProject;
  const judge = deps.jevJudge ?? realJevJudge;
  const t0 = now();
  let projectDir = null, report = null, error = null, captured;
  try {
    projectDir = mkdtempSync(join(tmpdir(), 'taster-eval-project-'));
    mkdirSync(join(projectDir, 'vendor'));
    copyFileSync(fetched.tarball, join(projectDir, 'vendor', `${SAMPLE_ALIAS}.tgz`));
    // Nothing but the dependency: no scripts, no config, nothing that could run before the sandbox does.
    writeFileSync(join(projectDir, 'package.json'), JSON.stringify({ name: 'taster-eval-project', version: '1.0.0', private: true, dependencies: { [SAMPLE_ALIAS]: `file:vendor/${SAMPLE_ALIAS}.tgz` } }));
    // Keep what Jev is handed for the SAMPLE (the pipeline names the package in the second argument), before
    // calling it: if Jev throws, the training row must not vanish with the crash.
    const capturing = (inputs, o) => { if (o?.package?.name === SAMPLE_ALIAS) captured = inputs; return judge(inputs, o); };
    report = await check(projectDir, { llm, sandbox, deps: { jevJudge: capturing } });
  } catch (e) {
    error = e;
  }
  const elapsedMs = now() - t0;

  let row;
  try { row = buildRow({ draw, fetched, report, jevInputs: captured, error, elapsedMs }); }
  catch { row = buildRow({ draw, fetched, report, error, elapsedMs }); } // features that cannot be built drop the Jev block, not the row
  row.reportPath = report ? saveReport(outDir, draw.id, report) : null;

  const workDir = report?.workDir;
  if (keep) log?.(`kept scratch (holds the sample): project ${projectDir}${isScratch(workDir) ? `, pipeline work ${workDir}` : ''}`);
  else {
    if (projectDir) removeQuietly(projectDir);
    if (isScratch(workDir)) removeQuietly(workDir);
  }
  return row;
}
