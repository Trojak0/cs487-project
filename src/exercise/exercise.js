// Stage 4 + 5 (exercise run): run a test program that USES an installed package, traced, inside the sandbox.
//
// Why this exists: the install stage only sees install scripts. 13 of the 30 drawn malicious samples declare
// none; they attack when require()d or when a function is called. The exercise run loads the package the way
// a victim's code would, records what happens with the same strace setup as the install, and normalizes it
// into Evidence with source 'exercise', so the same rules judge it.
//
// Reuse, not rebuild: we run in the scratch directory the sandboxed install already filled (its node_modules
// is what we load), with the SAME sandbox shape as install.js: the scratch directory is the only writable
// path, the node prefix is read-only, network egress is denied, HOME is the scratch home, and there is a
// timeout. Nothing from the package ever runs on the host.
//
// Tracing: strace wraps `node <program>` directly (traceScope 'all'). There is no npm here, so there is no
// "npm noise" to filter and every traced process is the exercise. That is also why the origin is simply
// 'exercise:<package>' for every process (see normalizeTrace's defaultOrigin and docs/design-exercise.md).
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { getPlatformSupport, run } from '@microsoft/mxc-sdk/v1';
import { normalizeTrace } from '../trace/normalize.js';
import { DECOY_ENV } from '../trace/decoys.js';
import { tamperedLogs } from '../trace/integrity.js';
import { buildStraceCommand } from '../trace/strace.js';
import { judge } from '../verdict/verdict.js';
import { generateProgram } from './llm-generator.js';
import { SUMMARY_MARKER } from './template.js';

const DEFAULT_TIMEOUT_MS = 30_000;
const MAX_OUTPUT_BYTES = 64 * 1024;

/** @typedef {import('./types.js').ExerciseResult} ExerciseResult */
/** @typedef {import('./types.js').TestProgram} TestProgram */
/** @typedef {import('../install/types.js').InstallResult} InstallResult */

const truncate = (s) => (s.length > MAX_OUTPUT_BYTES ? s.slice(0, MAX_OUTPUT_BYTES) + '\n[truncated]' : s);

/** The origin every exercise event carries. Package names are attacker text; the origin is data, escaped on print. */
export const exerciseOrigin = (name) => `exercise:${name}`;

/** Next free run number, so a second exercise on the same install keeps the first one's program and trace. */
function nextRunId(installDir, traceDir) {
  let n = 1;
  for (const dir of [installDir, traceDir]) {
    try {
      for (const f of readdirSync(dir)) {
        const m = /^(?:exercise-|\.taster-exercise-)(\d+)\.(?:log|cjs)$/.exec(f);
        if (m) n = Math.max(n, Number(m[1]) + 1);
      }
    } catch { /* empty */ }
  }
  return n;
}

/**
 * The exercise run's environment: decoy credentials (RT-6, src/trace/decoys.js) so environment-gated malware
 * acts, then the caller's extra variables (e.g. NODE_ENV=production for a second run: redteam-prod-gate),
 * then HOME and PATH, which a caller cannot override (HOME must stay the scratch home).
 * @param {{ homeDir: string, nodeBin: string, extra?: Record<string, string> }} p
 */
export function exerciseEnvironment({ homeDir, nodeBin, extra = {} }) {
  return { ...DECOY_ENV, ...extra, HOME: homeDir, PATH: `${dirname(nodeBin)}:/usr/local/bin:/usr/bin:/bin` };
}

/**
 * Parse the summary line the template prints. It is printed by code running next to the package, so a
 * package can forge or suppress it: it is informational (what was called), never evidence for a verdict.
 * @returns {object|null}
 */
export function parseSummary(stdout) {
  const line = String(stdout ?? '').split('\n').reverse().find((l) => l.startsWith(SUMMARY_MARKER));
  if (!line) return null;
  try { return JSON.parse(line.slice(SUMMARY_MARKER.length)); } catch { return null; }
}

/**
 * @param {InstallResult} installResult   from a sandboxed installPackage(); its scratch directory is reused
 * @param {Object} [opts]
 * @param {boolean} [opts.llm]            false forces the template (so does TASTER_NO_LLM=1)
 * @param {any} [opts.client]             injected Claude client (tests)
 * @param {string} [opts.model]
 * @param {TestProgram} [opts.program]    run this program instead of generating one (live script, tests)
 * @param {number} [opts.timeoutMs]       sandbox timeout for the run, default 30 s
 * @param {boolean} [opts.seccompBpf]     default true, as for the install
 * @param {boolean} [opts.trace]          default true; false only to measure tracing overhead (no evidence)
 * @param {Record<string,string>} [opts.env] extra environment for the run (e.g. NODE_ENV); HOME and PATH stay ours
 * @returns {Promise<ExerciseResult>}
 */
export async function exercisePackage(installResult, opts = {}) {
  const { timeoutMs = DEFAULT_TIMEOUT_MS, seccompBpf = true, trace = true } = opts;
  const pkg = { name: installResult?.package?.name ?? 'unknown', version: installResult?.package?.version ?? '0.0.0' };
  const empty = (program, error) => ({ package: pkg, program, run: { exitCode: -1, durationMs: 0, timedOut: false },
    output: { stdout: '', stderr: '' }, trace: null, evidence: null, error });

  // Refuse rather than guess: exercising a package that did not install would judge an empty run as SAFE.
  // Checked before generating, so a broken install never costs a model call.
  const notRun = (why) => empty(opts.program ?? { generator: 'template', model: null, source: '', notes: [`not generated: ${why}`] }, why);
  if (installResult?.error) return notRun(`install failed, nothing to exercise: ${installResult.error}`);
  const installDir = installResult?.installDir;
  if (!installDir || !existsSync(join(installDir, 'node_modules'))) return notRun('install directory has no node_modules');
  if (pkg.name === 'unknown') return notRun('install result does not name the installed package');
  const support = getPlatformSupport();
  if (!support.isSupported) return notRun(`MXC sandbox unavailable: ${support.reason}`);

  const program = opts.program ?? (await generateProgram(installResult, opts));

  // Same layout install.js made: <workDir>/{install,home,cache,input,trace}.
  const workDir = dirname(installDir);
  const homeDir = join(workDir, 'home');
  const traceDir = join(workDir, 'trace');
  for (const d of [homeDir, traceDir]) mkdirSync(d, { recursive: true });
  const id = nextRunId(installDir, traceDir);
  const traceFile = join(traceDir, `exercise-${id}.log`);
  // The program sits in the install directory so require('<name>') and import('<name>') resolve through its
  // node_modules exactly as they would in a victim's project. .cjs: CommonJS regardless of any package.json.
  const programFile = join(installDir, `.taster-exercise-${id}.cjs`);
  writeFileSync(programFile, program.source);

  const nodeBin = process.execPath;
  const prefix = dirname(dirname(nodeBin));
  const nodeCommand = `"${nodeBin}" "${programFile}"`;
  // trace:false exists only to measure tracing overhead (live script); a run without a trace has no evidence.
  const command = trace ? buildStraceCommand({ traceFile, command: nodeCommand, seccompBpf }) : nodeCommand;

  const started = Date.now();
  let exec;
  let error;
  try {
    exec = await run({
      command,
      workingDirectory: installDir,
      filesystem: { readwritePaths: [workDir], readonlyPaths: [prefix] },
      network: { egress: { default: 'deny' } },
      environment: exerciseEnvironment({ homeDir, nodeBin, extra: opts.env }),
      inheritDefaultEnvironment: true,
      timeoutMs,
    });
  } catch (e) {
    error = `sandbox failure: ${e instanceof Error ? e.message : String(e)}`;
  }
  const durationMs = Date.now() - started;

  let evidence = null;
  if (existsSync(traceFile)) {
    evidence = normalizeTrace(readFileSync(traceFile, 'utf8'), {
      traceScope: 'all',
      source: 'exercise',
      defaultOrigin: exerciseOrigin(pkg.name),
      workDir,
      installDir,
      nodePrefix: prefix,
    });
  } else if (trace && !error) {
    error = 'tracing was requested but strace produced no trace file';
  }
  // A non-zero exit is not an error here: the program exits 0 itself, so anything else means the package
  // crashed it or the timeout killed it. Both are facts for the report; the trace up to that point is valid.
  return {
    package: pkg,
    program,
    run: { exitCode: exec?.exitCode ?? -1, durationMs, timedOut: exec?.timedOut ?? false },
    output: { stdout: truncate(exec?.stdout ?? ''), stderr: truncate(exec?.stderr ?? '') },
    trace: evidence ? traceFile : null,
    evidence,
    ...(error ? { error } : {}),
  };
}

/**
 * Judge an exercise run with the same rules as the install. Thin on purpose: the rules already count
 * 'exercise:' origins as package activity (verdict.js), so this only refuses to call a run SAFE when there
 * is nothing to judge.
 * @param {ExerciseResult} result
 * @returns {import('../verdict/types.js').Verdict | null}  null when the run produced no evidence, or a trace without the
 *   program in it (treat as FAILED, never SAFE)
 */
export function judgeExercise(result) {
  if (!result?.evidence) return null;
  const v = judge(result.evidence);
  // RT-7: the package can truncate this run's log too (it sits in the writable scratch dir). A deleted log
  // already gives no evidence (null, FAILED); a truncated one leaves a hole of NUL bytes.
  const tampered = result.trace ? tamperedLogs([result.trace]) : [];
  if (tampered.length) return { ...v, verdict: 'MALICIOUS', findings: [...tampered, ...v.findings] };
  // A trace with no process of the program in it (strace could not attach, node never started) is an empty
  // Evidence, which the rules call SAFE. For an exercise run that means the check did not happen: no evidence.
  if (!result.evidence.processes.some((p) => String(p.origin).startsWith('exercise'))) return null;
  return v;
}
