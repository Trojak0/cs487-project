#!/usr/bin/env node
// taster: check a project's dependencies BEFORE they ever run on your machine.
//
//   taster check [dir]        run before `npm i`; exit 0 means it is safe to install
//   taster check --json       machine-readable result (for CI)
//   taster check --help       every option
//
// What `check` does (the pipeline is src/pipeline/pipeline.js; this file only parses arguments, prints and exits):
//   1. Pin the dependency tree, download every tarball (host, no scripts), `npm ci --offline` inside the MXC
//      sandbox with install scripts ON, each script traced with strace; judge the trace with the rules.
//   2. Per package: metadata, claims, then the direct dependencies are exercised in the sandbox and the
//      behavior is compared with the claims.
// Exit codes: 0 PASS, 1 BLOCKED (malicious), 2 REVIEW (suspicious), 3 FAILED (we could not check it).
import { realpathSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { asciiJson } from '../metadata/cli.js';
import { parseArgs } from './args.js';
import { llmLine, printable, renderReport, runLine } from './render.js';
import { modelLine, renderSummary, stepLine } from './summary.js';

export { printable };

export const EXIT = { PASS: 0, BLOCKED: 1, REVIEW: 2, FAILED: 3 };

/**
 * Decide the overall outcome. Kept separate and pure so the "never PASS a broken check" rule is testable.
 * A malicious finding wins even if the install then failed (malware often breaks the install it rides on).
 * Otherwise any failure to install or trace is FAILED, never PASS: no evidence is not evidence of safety.
 */
export function outcome({ installError, traced, verdict }) {
  if (verdict?.verdict === 'MALICIOUS') return 'BLOCKED';
  if (installError || !traced || !verdict || verdict.verdict === 'UNKNOWN') return 'FAILED';
  if (verdict.verdict === 'SUSPICIOUS') return 'REVIEW';
  return 'PASS';
}

/** Group findings by the install script that caused them, in the order the scripts ran. */
export function findingsByScript(scriptsRun, findings) {
  const rows = scriptsRun.map((s) => ({ origin: `lifecycle:${s.package}:${s.event}`, package: s.package, event: s.event, findings: [] }));
  const byOrigin = new Map(rows.map((r) => [r.origin, r]));
  for (const f of findings) {
    if (!byOrigin.has(f.origin)) { // e.g. lifecycle:unknown. Fail loud: it gets its own row.
      const row = { origin: f.origin, package: null, event: null, findings: [] };
      rows.push(row);
      byOrigin.set(f.origin, row);
    }
    byOrigin.get(f.origin).findings.push(f);
  }
  return rows;
}

const USAGE = `usage: taster check [project-dir] [options]

  Installs the project's whole dependency tree inside a sandbox with no network, records what every install
  script does, then exercises each direct dependency (loads it, calls its API) and judges what it did.
  Run it before npm install.

  options:
    --json          machine-readable result only (CI); always holds every detail
    --no-llm        no model: static claims and template test programs only; nothing is sent to an API
    --fast          install-time check only; skip the exercise stage
    --deep          model-written claims for every installed package, not only direct and scripted ones
    --env-variants  also load each direct dependency with NODE_ENV=production
    -v, --verbose   everything: each run live, every package's table row and detail, the model's test program
                    (the default output is a short summary of what was found and what to do next)

  The model is ON by default when an API key is available (package files are sent to the API). TASTER_NO_LLM=1
  also turns it off.

  exit codes: 0 PASS, 1 BLOCKED, 2 REVIEW, 3 FAILED`;

// Colour only the verdict line, and only on a terminal: the rest of the report is plain text, so pasting it
// into a ticket or a test never carries escape codes.
const PAINT = { PASS: '1;32', BLOCKED: '1;31', REVIEW: '1;33', FAILED: '1;31' };
const paintResult = (line) => {
  const m = /^VERDICT +(PASS|BLOCKED|REVIEW|FAILED)/.exec(line);
  return m ? `\x1b[${PAINT[m[1]]}m${line}\x1b[0m` : line;
};

/**
 * The CLI, with its edges injectable so tests run it without a sandbox, a network or a model.
 * @param {string[]} argv  process.argv.slice(2)
 * @param {{ log?: (s?: string) => void, checkProject?: Function, decide?: Function, model?: string, color?: boolean }} [io]
 *   checkProject: the pipeline (default: src/pipeline/pipeline.js, imported only when a check actually runs, because
 *   it needs the MXC SDK); decide: should the model be used, {use, why}; model: its name; color: ANSI on the verdict line.
 * @returns {Promise<number>} the exit code
 */
export async function main(argv, io = {}) {
  const color = io.color ?? Boolean(process.stdout.isTTY && !process.env.NO_COLOR);
  const log = (s = '') => (io.log ?? console.log)(s);
  const args = parseArgs(argv);
  if (args.errors.length) {
    for (const l of USAGE.split('\n')) log(l);
    log('');
    for (const e of args.errors) log(`error: ${printable(e)}`);
    return EXIT.FAILED;
  }
  if (args.help) { for (const l of USAGE.split('\n')) log(l); return EXIT.PASS; }

  const { json, noLlm, fast, deep, envVariants, verbose } = args.flags;
  const projectDir = resolve(args.dir);
  const say = (s) => { if (!json) log(s); };

  let model = io.model, decide = io.decide, checkProject = io.checkProject;
  if (!json && !noLlm) {
    // Imported lazily with the pipeline's own policy, so what the banner says is what the pipeline will do.
    decide ??= (await import('../exercise/llm-generator.js')).llmWanted;
    model ??= (await import('../llm/claude.js')).DEFAULT_MODEL;
  }
  const modelDecision = noLlm ? { use: false, why: 'LLM disabled by option' } : decide({ llm: true });
  say(`TASTER check: ${printable(projectDir)}`);
  if (verbose) say(llmLine(modelDecision, { model, asked: noLlm }));
  else {
    say('Running your dependencies in a sandbox with no network and watching what they do. Nothing runs on this machine.');
    say(modelLine(modelDecision, { model, asked: noLlm }));
    say('');
  }
  for (const w of args.warnings) say(`warning: ${printable(w)}`);

  const emit = (line) => log(color ? paintResult(line) : line);
  let report;
  try {
    checkProject ??= (await import('../pipeline/pipeline.js')).checkProject;
    report = await checkProject(projectDir, {
      llm: !noLlm, fast, deep, envVariants,
      // -v: the raw `stage N` lines. Default: one `[n/total]` line per step (the pipeline names the step; we word it).
      progress: json ? undefined : verbose ? (l) => log(l) : (_l, meta) => { const s = meta?.step ? stepLine(meta.step, { fast }) : null; if (s) log(s); },
      onRun: verbose && !json ? (p, r) => log(runLine(p, r)) : undefined,
    });
  } catch (e) {
    // Preparation failed (no package.json, unsupported dependency source, download failed...).
    const message = e instanceof Error ? e.message : String(e);
    if (json) log(asciiJson({ outcome: 'FAILED', error: message }));
    else { log(''); emit(`VERDICT  FAILED   could not prepare the check: ${printable(message)}`); }
    return EXIT.FAILED;
  }

  const code = EXIT[report.outcome] ?? EXIT.FAILED;
  if (json) {
    // The install-only fields keep their old names and meaning (packages is a count, verdict is the whole
    // project's rules verdict), so existing CI scripts keep working; every stage's output is added beside them.
    log(asciiJson({
      outcome: report.outcome, reasons: report.reasons, project: report.project, packages: report.install.packages,
      scriptsRun: report.install.scriptsRun, verdict: report.install.verdict, error: report.install.error,
      warnings: report.install.warnings, workDir: report.workDir,
      packageReports: report.packages, timings: report.timings, llm: report.llm, notes: report.notes,
      options: { llm: !noLlm, fast, deep, envVariants },
    }));
    return code;
  }
  if (verbose) for (const line of renderReport(report, { fast, verbose })) emit(line);
  else { log(''); for (const line of renderSummary(report, { fast })) emit(line); }
  return code;
}

// Run only when executed directly (tests import the pure helpers above).
// realpath, because `npm link` runs this file through a symlink named `taster`.
const invoked = (() => { try { return realpathSync(process.argv[1]); } catch { return ''; } })();
if (invoked === fileURLToPath(import.meta.url)) {
  process.exitCode = await main(process.argv.slice(2));
}
