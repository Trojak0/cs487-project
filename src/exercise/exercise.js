// Stage 4 + 5 (exercise run): run a test program that USES an installed package, traced, inside the sandbox.
// Ported from Adam's version (read in full) with these changes, each one tested in test/exercise-run.test.js:
//   - the package name is validated before it reaches a path or require() (src/install/package-name.js);
//   - the program and trace files are created and read through src/exercise/files.js (symlink-safe);
//   - the sandbox SDK is imported lazily, after the checks that need no sandbox, so those are testable anywhere,
//     and a `sandbox` option lets tests stand in for it;
//   - judging uses exerciseOutcome(): a run that did not finish cleanly can never be judged SAFE (UNKNOWN);
//   - the model generator is not here yet (stage 4c): the program is always the deterministic template.
//
// Why this exists: the install stage only sees install scripts. 13 of the 30 drawn malicious samples declare
// none; they attack when require()d or when a function is called. The exercise run loads the package the way
// a victim's code would, records what happens with the same strace setup as the install, and normalizes it
// into Evidence with source 'exercise', so the same rules judge it.
//
// Same sandbox shape as install.js: the scratch directory is the only writable path, the node prefix is
// read-only, network egress is denied, HOME is the scratch home, there is a timeout. Nothing from the package
// ever runs on the host. Tracing: strace wraps `node <program>` directly (traceScope 'all'); there is no npm
// here, so every traced process is the exercise and its origin is simply 'exercise:<package>'.
import { existsSync, mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { isPackageName } from '../install/package-name.js';
import { DECOY_ENV } from '../trace/decoys.js';
import { holeFinding } from '../trace/integrity.js';
import { normalizeTrace } from '../trace/normalize.js';
import { buildStraceCommand } from '../trace/strace.js';
import { judge } from '../verdict/verdict.js';
import { createProgramFile, readTraceFile } from './files.js';
import { buildTemplateProgram, SUMMARY_MARKER } from './template.js';

const DEFAULT_TIMEOUT_MS = 30_000;
const MAX_OUTPUT_BYTES = 64 * 1024;

/** @typedef {import('./types.js').ExerciseResult} ExerciseResult */
/** @typedef {import('./types.js').TestProgram} TestProgram */
/** @typedef {import('../install/types.js').InstallResult} InstallResult */

const truncate = (s) => (s.length > MAX_OUTPUT_BYTES ? s.slice(0, MAX_OUTPUT_BYTES) + '\n[truncated]' : s);

/** The origin every exercise event carries. Package names are attacker text; the origin is data, escaped on print. */
export const exerciseOrigin = (name) => `exercise:${name}`;

/**
 * The exercise run's environment: decoy credentials (RT-6, src/trace/decoys.js) so environment-gated malware
 * acts, then the caller's extra variables (e.g. NODE_ENV=production for a second run), then HOME and PATH,
 * which a caller cannot override (HOME must stay the scratch home).
 * @param {{ homeDir: string, nodeBin: string, extra?: Record<string, string> }} p
 */
export function exerciseEnvironment({ homeDir, nodeBin, extra = {} }) {
  return { ...DECOY_ENV, ...extra, HOME: homeDir, PATH: `${dirname(nodeBin)}:/usr/local/bin:/usr/bin:/bin` };
}

/**
 * Parse the summary line the template prints. It is printed by code running next to the package, so a
 * package can forge it: it is informational (what was called), never evidence of good behavior.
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
 * @param {TestProgram} [opts.program]    run this program instead of the template (live script, tests)
 * @param {number} [opts.timeoutMs]       sandbox timeout for the run, default 30 s
 * @param {boolean} [opts.seccompBpf]     default true, as for the install
 * @param {boolean} [opts.trace]          default true; false only to measure tracing overhead (no evidence)
 * @param {Record<string,string>} [opts.env] extra environment for the run (e.g. NODE_ENV); HOME and PATH stay ours
 * @param {{ getPlatformSupport: Function, run: Function }} [opts.sandbox]  stand-in for the MXC SDK (tests only)
 * @returns {Promise<ExerciseResult>}
 */
export async function exercisePackage(installResult, opts = {}) {
  const { timeoutMs = DEFAULT_TIMEOUT_MS, seccompBpf = true, trace = true } = opts;
  const pkg = { name: installResult?.package?.name ?? 'unknown', version: installResult?.package?.version ?? '0.0.0' };
  const empty = (program, error) => ({ package: pkg, program, run: { exitCode: -1, durationMs: 0, timedOut: false },
    output: { stdout: '', stderr: '' }, trace: null, evidence: null, error });

  // Refuse rather than guess: exercising a package that did not install would judge an empty run as SAFE.
  const notRun = (why) => empty(opts.program ?? { generator: 'template', model: null, source: '', notes: [`not generated: ${why}`] }, why);
  if (installResult?.error) return notRun(`install failed, nothing to exercise: ${installResult.error}`);
  const installDir = installResult?.installDir;
  if (!installDir || !existsSync(join(installDir, 'node_modules'))) return notRun('install directory has no node_modules');
  if (pkg.name === 'unknown') return notRun('install result does not name the installed package');
  // The name comes from the package's own manifest. It becomes require(name) inside the program, so a name
  // like "../../x" would load a file instead of a package.
  if (!isPackageName(pkg.name)) return notRun('the installed package has a name that is not a valid npm package name');

  const sandbox = opts.sandbox ?? (await import('@microsoft/mxc-sdk/v1'));
  const support = sandbox.getPlatformSupport();
  if (!support.isSupported) return notRun(`MXC sandbox unavailable: ${support.reason}`);

  /** @type {TestProgram} */
  const program = opts.program ?? { generator: 'template', model: null, source: buildTemplateProgram(pkg.name), notes: [] };

  // Same layout install.js made: <workDir>/{install,home,cache,input,trace}.
  const workDir = dirname(installDir);
  const homeDir = join(workDir, 'home');
  const traceDir = join(workDir, 'trace');
  for (const d of [homeDir, traceDir]) if (!existsSync(d)) mkdirSync(d);
  // The program sits in the install directory so require('<name>') resolves through its node_modules exactly
  // as in a victim's project. .cjs: CommonJS regardless of any package.json.
  const { programFile, traceFile } = createProgramFile(installDir, traceDir, program.source);

  const nodeBin = process.execPath;
  const prefix = dirname(dirname(nodeBin));
  const nodeCommand = `"${nodeBin}" "${programFile}"`;
  const command = trace ? buildStraceCommand({ traceFile, command: nodeCommand, seccompBpf }) : nodeCommand;

  const started = Date.now();
  let exec;
  let error;
  try {
    exec = await sandbox.run({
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
  if (trace) {
    try {
      evidence = normalizeTrace(readTraceFile(traceFile), {
        traceScope: 'all', source: 'exercise', defaultOrigin: exerciseOrigin(pkg.name), workDir, installDir, nodePrefix: prefix,
      });
    } catch (e) {
      // Missing, a symlink, a directory or a FIFO: no usable evidence. Never SAFE (judgeExercise gives null).
      if (!error) error = `the trace file could not be read safely: ${e instanceof Error ? e.message : String(e)}`;
    }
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
 * Did the exercise run finish the way an honest run does? The exercise counterpart of installOutcome().
 * ok only if there is no error, a trace, no timeout, exit code 0, a process of the program in the trace, and
 * the program's summary line on stdout. The summary can be forged, so it never counts as evidence of good
 * behavior; its ABSENCE is the signal: a package that ends the process some way our stubs do not catch (for
 * example process.reallyExit(0)) exits 0 without it.
 * @param {ExerciseResult} result
 * @returns {import('../verdict/types.js').InstallOutcome}
 */
export function exerciseOutcome(result) {
  const bad = (reason) => ({ ok: false, reason });
  if (result.error) return bad(result.error);
  if (!result.trace || !result.evidence) return bad('no trace was recorded');
  if (result.run.timedOut) return bad('the exercise timed out');
  if (result.run.exitCode !== 0) return bad(`the exercise program exited with code ${result.run.exitCode}`);
  if (!result.evidence.processes.some((p) => String(p.origin).startsWith('exercise'))) return bad('the trace holds no process of the test program');
  if (!parseSummary(result.output.stdout)) return bad('the test program ended without printing its summary (something stopped it early)');
  return { ok: true };
}

/**
 * Judge an exercise run with the same rules as the install.
 * @param {ExerciseResult} result
 * @returns {import('../verdict/types.js').Verdict | null}  null only when the run produced no evidence at all (the
 *   caller reports FAILED, never SAFE). A run that did not finish cleanly gives UNKNOWN when nothing was found.
 */
export function judgeExercise(result) {
  if (!result?.evidence) return null;
  const v = judge(result.evidence, exerciseOutcome(result));
  // RT-7: the package can truncate this run's log too (it sits in the writable scratch dir). A deleted log
  // gives no evidence (null above); a truncated one leaves a hole of NUL bytes. Read through the safe reader.
  let nul = 0;
  try { for (const b of Buffer.from(readTraceFile(result.trace), 'utf8')) if (b === 0) nul++; } catch { nul = -1; }
  if (nul !== 0) {
    const f = nul > 0 ? holeFinding(result.trace, nul)
      : { rule: 'TRACE_TAMPERED', severity: 'HIGH', origin: 'trace', summary: 'The exercise trace could not be re-read safely after the run: it was replaced while the package ran', evidence: [{ type: 'trace' }] };
    return { ...v, verdict: 'MALICIOUS', findings: [f, ...v.findings] };
  }
  return v;
}
