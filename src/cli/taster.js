#!/usr/bin/env node
// taster: check a project's dependencies BEFORE they ever run on your machine.
//
//   taster check [dir]        run before `npm i`; exit 0 means it is safe to install
//   taster check --json       machine-readable result (for CI), every stage's output included
//   taster check --no-llm     no model calls: static claims, template test programs (offline, free)
//   taster check --fast       skip stage 4 (install-time check only)
//   taster check --deep       LLM claims for every installed package, not only direct and scripted ones
//   taster check --env-variants  also load each direct dependency with NODE_ENV=production (one more run each)
//
// What `check` does (src/pipeline/pipeline.js runs it; docs/design-taster-check.md explains it):
//   1. Pin and download the tree on the host (no scripts), `npm ci --offline` in the MXC sandbox with install
//      scripts ON and traced; normalize the trace (6) and judge it with the rules (8a).
//   2. Metadata checks on every installed package (typosquats, manifest tricks).
//   3. Claims: what each package SAYS it does (LLM for direct + scripted packages, static otherwise).
//   4. Exercise each direct dependency in the sandbox: require() it, then call its API (template + LLM program).
//   7. Compare each package's claims with what it actually did.
//   8b. Jev, the learned judge, with the explainable rules as its floor.
// Exit codes: 0 PASS, 1 BLOCKED (malicious), 2 REVIEW (read the findings), 3 FAILED (we could not check it).
import { realpathSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkProject, envLabel } from '../pipeline/pipeline.js';
import { asciiJson } from '../metadata/cli.js';

export const EXIT = { PASS: 0, BLOCKED: 1, REVIEW: 2, FAILED: 3 };

// Package names, script output and paths in findings all come from the packages being checked.
// Print only printable ASCII so a hostile name cannot inject terminal escape sequences.
export const printable = (s) => String(s).replace(/[^\x20-\x7e]/g, (c) => `\\x${c.charCodeAt(0).toString(16).padStart(2, '0')}`);

const tty = process.stdout.isTTY && !process.env.NO_COLOR;
const paint = (code) => (s) => (tty ? `\x1b[${code}m${s}\x1b[0m` : s);
const red = paint('1;31'), green = paint('1;32'), yellow = paint('1;33'), dim = paint('2'), bold = paint('1');

/**
 * The install-only outcome (stages 1, 6, 8a). Kept, pure and tested, because it is the floor the full
 * pipeline's combineOutcome() extends: a malicious finding wins even if the install then failed (malware often
 * breaks the install it rides on), and any failure to install or trace is FAILED, never PASS.
 */
export function outcome({ installError, traced, verdict }) {
  if (verdict?.verdict === 'MALICIOUS') return 'BLOCKED';
  if (installError || !traced || !verdict) return 'FAILED';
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

// ---- rendering (pure, so a test can check it) ----------------------------------------------------------------
const SHORT = { SAFE: 'SAFE', SUSPICIOUS: 'SUSP', MALICIOUS: 'MAL' };
const SEV = { HIGH: 0, MEDIUM: 1, LOW: 2, INFO: 3 };
const worstSeverity = (fs) => (fs ?? []).reduce((w, f) => (w === null || SEV[f.severity] < SEV[w] ? f.severity : w), null);
const sevShort = (s) => ({ HIGH: 'HIGH', MEDIUM: 'MED', LOW: 'LOW' }[s] ?? 'ok');
const clip = (s, n) => (s.length > n ? `${s.slice(0, n - 3)}...` : s);
const color = (s, text) => (/^(MAL|BLOCK|HIGH)/.test(s) ? red(text) : /^(SUSP|MED|MANUAL|REVIEW|FAIL)/.test(s) ? yellow(text) : text);

/** Metadata findings worth a column: LOW and above (INFO, like "has an install script", is a fact, not a finding). */
const metaFindings = (p) => (p.metadata?.findings ?? []).filter((f) => f.severity !== 'INFO');

/** The per-package table cells. Exported for tests. */
export function packageRow(p) {
  // '-' only when nothing ran AND the rules found nothing: a script whose trace was deleted (TRACE_MISSING) is
  // not in scriptsRan, and must not look like a package without install scripts.
  const install = p.scriptsRan.length || p.rules?.install?.findings.length ? SHORT[p.rules?.install?.verdict] ?? '?' : '-';
  let exercise = '-';
  if (p.exercise.skipped === '--fast') exercise = 'skipped';
  else if (p.exercise.runs.length) {
    // The worst load run (with --env-variants there is one per environment); a run with no evidence is FAIL.
    const loads = p.exercise.runs.filter((r) => r.kind === 'load');
    const loadRank = (r) => (!r.verdict ? 3 : ['SAFE', 'SUSPICIOUS', 'MALICIOUS'].indexOf(r.verdict.verdict));
    const load = loads.reduce((w, r) => (!w || loadRank(r) > loadRank(w) ? r : w), null);
    const api = p.exercise.runs.filter((r) => r.kind === 'api');
    const apiWorst = api.reduce((w, r) => (!r.verdict ? 'FAIL' : w === 'FAIL' ? w : (['SAFE', 'SUSP', 'MAL'].indexOf(SHORT[r.verdict.verdict]) > ['SAFE', 'SUSP', 'MAL'].indexOf(w) ? SHORT[r.verdict.verdict] : w)), 'SAFE');
    exercise = `${load?.verdict ? SHORT[load.verdict.verdict] : 'FAIL'}/${api.length ? apiWorst : '-'}${api.some((r) => r.generator === 'llm') ? '+llm' : ''}`;
  }
  const metadata = sevShort(worstSeverity(metaFindings(p)));
  const claims = `${p.claims?.extractor ?? 'none'} ${sevShort(worstSeverity(p.comparison?.findings))}`;
  const jev = p.jev ? `${p.jev.decision === 'MANUAL_REVIEW' ? 'REVIEW' : p.jev.decision} ${p.jev.pMalicious.toFixed(2)}` : 'none';
  const kind = p.group === 'devDependencies' ? ' (dev)' : p.direct ? ' (dep)' : '';
  return { name: `${printable(p.name)}@${printable(p.version)}${kind}`, install, exercise, metadata, claims, jev };
}

/** Does this package need a details section? Any finding from any stage, or a Jev decision other than ALLOW. */
export function hasFindings(p) {
  return Boolean(p.rules?.install?.findings.length || p.exercise.runs.some((r) => !r.verdict || r.verdict.findings.length || r.error)
    || p.comparison?.findings.length || metaFindings(p).some((f) => f.severity !== 'LOW') || (p.jev && p.jev.decision !== 'ALLOW'));
}

const fmtFinding = (f) => `[${f.severity}] ${f.rule}: ${printable(clip(String(f.summary), 220))}`;
const secs = (ms) => `${((ms ?? 0) / 1000).toFixed(1)}s`;

/**
 * The whole human-readable report, as lines.
 * @param {Object} r  the report from checkProject()
 * @param {{ fast?: boolean }} [o]
 */
export function renderReport(r, o = {}) {
  const out = [];
  const log = (s = '') => out.push(s);
  const inst = r.install;
  log(`\n${inst.packages} packages installed (stage 1 took ${secs(r.timings.install)}), lockfile sha256 ${r.project.sha256.slice(0, 12)}...`);
  const untraced = (inst.verdict?.findings ?? []).filter((f) => f.rule === 'TRACE_MISSING').length;
  if (untraced) log(`${untraced} install script(s) ran with no trace left (TRACE_MISSING: the log was deleted); see the findings below.`);
  else if (!inst.scriptsRun.length) log('No install scripts ran, so nothing executed at install time.');
  else log(`${inst.scriptsRun.length} install script(s) ran: ${inst.scriptsRun.map((s) => printable(`${s.package ?? 'unknown'} ${s.event ?? ''}`.trim())).join(', ')}`);
  if (inst.verdict) log(`Install-time rules verdict for the whole tree (stages 1+6+8a, what \`taster check --fast\` decides on): ${color(SHORT[inst.verdict.verdict], inst.verdict.verdict)}`);

  // Install-script findings that belong to no installed package: 'lifecycle:unknown', or the project's own scripts.
  // Also every origin a package's own rules already show (a TRACE_MISSING names a script that is not in scriptsRan).
  const owned = new Set([...r.packages.flatMap((p) => (p.scriptNames ?? [p.name]).flatMap((n) => p.scriptsRan.map((e) => `lifecycle:${n}:${e}`))),
    ...r.packages.flatMap((p) => (p.rules?.install?.findings ?? []).map((f) => f.origin))]);
  const loose = (inst.verdict?.findings ?? []).filter((f) => !owned.has(f.origin));
  if (loose.length) {
    log(bold('\nInstall-script findings not tied to an installed package:'));
    for (const f of loose) log(`  ${printable(f.origin)}  ${fmtFinding(f)}`);
  }

  if (r.packages.length) {
    const rows = r.packages.map(packageRow);
    const head = { name: 'PACKAGE', install: 'INSTALL', exercise: 'EXERCISE', metadata: 'META', claims: 'CLAIMS/CMP', jev: 'JEV p' };
    const cols = ['name', 'install', 'exercise', 'metadata', 'claims', 'jev'];
    const width = Object.fromEntries(cols.map((c) => [c, Math.min(c === 'name' ? 44 : 16, Math.max(head[c].length, ...rows.map((x) => x[c].length)))]));
    const line = (x, paintIt) => cols.map((c) => { const v = clip(x[c], width[c]).padEnd(width[c]); return paintIt && c !== 'name' ? color(x[c], v) : v; }).join('  ').trimEnd();
    log('');
    log(bold(line(head, false)));
    for (const x of rows) log(line(x, true));
    log(dim('  INSTALL: rules on its own install scripts (- none ran). EXERCISE: load run (require) / API programs (+llm: a model-written one too).'));
    log(dim('  META: worst metadata finding. CLAIMS/CMP: extractor and worst claims-vs-behavior finding. JEV: decision and p(malicious).'));
  }

  const detailed = r.packages.filter(hasFindings);
  for (const p of detailed) {
    log(bold(`\n${printable(p.name)}@${printable(p.version)}`) + dim(`  ${p.direct ? (p.group ?? 'dependency') : 'transitive'}${p.scriptsRan.length ? `; ran ${printable(p.scriptsRan.join(', '))}` : ''}`));
    if (p.rules?.install?.findings.length) {
      log(`  install    rules ${p.rules.install.verdict}`);
      for (const f of p.rules.install.findings) log(`             ${fmtFinding(f)}`);
    }
    for (const run of p.exercise.runs) {
      const label = (run.kind === 'load' ? 'load run (require)' : `${run.generator} API program${run.model ? ` (${printable(run.model)})` : ''}`) + printable(envLabel(run.env));
      const v = run.verdict ? run.verdict.verdict : `NO EVIDENCE${run.error ? `: ${printable(run.error)}` : ''}`;
      const advisory = run.kind === 'api' && run.verdict?.verdict === 'SUSPICIOUS' ? dim('  (reported; only MALICIOUS decides for an API run)') : '';
      if (!run.verdict || run.verdict.findings.length) {
        log(`  exercise   ${label}: ${v}${advisory}`);
        for (const f of run.verdict?.findings ?? []) log(`             ${fmtFinding(f)}`);
      }
    }
    for (const n of p.exercise.notes ?? []) log(dim(`  exercise   note: ${printable(clip(n, 200))}`));
    if (p.comparison?.findings.length) {
      log(`  compare    claims (${p.claims?.extractor ?? 'none'}) vs behavior`);
      for (const f of p.comparison.findings) log(`             ${fmtFinding(f)}`);
    }
    const mf = metaFindings(p);
    if (mf.length) {
      log('  metadata');
      for (const f of mf) log(`             ${fmtFinding(f)}`);
    }
    if (p.jev) {
      const reasons = p.jev.explanation.slice(0, 3).map((e) => `${e.name} ${e.contribution >= 0 ? '+' : ''}${e.contribution.toFixed(2)}`).join(', ');
      log(`  jev        ${p.jev.decision} (p=${p.jev.pMalicious.toFixed(3)}; rules ${p.jev.rules.verdict})${reasons ? dim(`  top: ${reasons}`) : ''}`);
      for (const n of p.jev.notes.filter((x) => /^(override|placeholder weights: Jev says)/.test(x))) log(dim(`             ${printable(clip(n, 220))}`));
    }
  }

  if (r.reasons.length) {
    log(bold('\nWhy:'));
    for (const x of r.reasons) log(`  ${color(x.outcome, x.outcome.padEnd(7))}  stage ${x.stage.padEnd(8)} ${x.package ? `${printable(x.package)}: ` : ''}${printable(clip(x.why, 200))}`);
  }

  if (inst.error) {
    log(`\ninstall error: ${printable(inst.error)}`);
    if (inst.stderrTail) log(dim(printable(inst.stderrTail).replace(/\\x0a/g, '\n')));
  }
  for (const n of [...(inst.verdict?.notes ?? []), ...inst.warnings, ...r.notes]) log(dim(`note: ${printable(clip(n, 300))}`));

  const t = r.timings;
  log(dim(`\ntime: install ${secs(t.install)}, metadata ${secs(t.metadata)}, claims ${secs(t.claims)}, exercise ${secs(t.exercise)} (claims and exercise overlap), compare ${secs(t.compare)}, jev ${secs(t.jev)}; total ${secs(t.total)}`));
  log(dim(`LLM: ${r.llm.calls.length} call(s), $${r.llm.usd.toFixed(4)} (ledger delta $${r.llm.ledgerUsd.toFixed(4)})`));
  log(dim(`report: ${printable(join(r.workDir, 'report.json'))}`));
  if (o.fast) log(dim('limit: --fast checks what runs at INSTALL time only; code that misbehaves when imported was not exercised.'));
  else log(dim('limit: only direct dependencies are exercised, with made-up arguments; time-, environment- or sandbox-gated behavior can stay hidden.'));
  const headline = {
    PASS: green(`RESULT: PASS     nothing suspicious at install time${o.fast ? '' : ' or on require()'}. Safe to run: npm ci`),
    BLOCKED: red('RESULT: BLOCKED  a dependency behaved maliciously. Do not install.'),
    REVIEW: yellow('RESULT: REVIEW   something needs a person: read the findings above before installing.'),
    FAILED: red('RESULT: FAILED   the check could not complete, so this is NOT a pass.'),
  }[r.outcome];
  log(`\n${headline}`);
  return out;
}

async function check(dir, { json, llm, fast, deep, envVariants }) {
  const projectDir = resolve(dir);
  const log = (s = '') => { if (!json) console.log(s); };
  log(bold(`TASTER check: ${printable(projectDir)}`));

  let report;
  try {
    report = await checkProject(projectDir, { llm, fast, deep, envVariants, progress: (l) => log(dim(l)) });
  } catch (e) {
    // Preparation failed (no package.json, unsupported dependency source, download failed...).
    const message = e instanceof Error ? e.message : String(e);
    if (json) console.log(asciiJson({ outcome: 'FAILED', error: message }));
    else console.log(`\n${red('RESULT: FAILED')}  could not prepare the install: ${printable(message)}`);
    return EXIT.FAILED;
  }

  if (json) {
    // The install-only fields keep their old names and meaning (packages is a count, verdict is the whole
    // project's rules verdict), so existing CI scripts keep working; every stage's output is added beside them.
    console.log(asciiJson({
      outcome: report.outcome, reasons: report.reasons, project: report.project, packages: report.install.packages,
      scriptsRun: report.install.scriptsRun, verdict: report.install.verdict, error: report.install.error,
      warnings: report.install.warnings, workDir: report.workDir,
      packageReports: report.packages, timings: report.timings, llm: report.llm, notes: report.notes,
      options: { llm, fast, deep, envVariants },
    }));
    return EXIT[report.outcome];
  }
  for (const line of renderReport(report, { fast })) console.log(line);
  return EXIT[report.outcome];
}

function usage() {
  console.log(`usage: taster check [project-dir] [--json] [--no-llm] [--fast] [--deep] [--env-variants]

  Installs the project's whole dependency tree inside a sandbox with no network, records what every
  install script does, loads and calls each direct dependency in the same sandbox, compares what each
  package says it does with what it did, and judges it. Run it before npm install.

  --json     machine-readable result with every stage's output
  --no-llm   no model calls (static claims, template test programs); also the default without an API key
  --fast     install-time check only (skip loading and calling the dependencies)
  --deep     model-extracted claims for every installed package, not only direct and scripted ones
  --env-variants  also load each direct dependency with NODE_ENV=production, for payloads that wait
             for production (one more sandboxed run per direct dependency, about 1-2 s each)

  exit codes: 0 PASS, 1 BLOCKED, 2 REVIEW, 3 FAILED`);
}

async function main(argv) {
  const [cmd, ...rest] = argv;
  if (cmd !== 'check') { usage(); return cmd === undefined || cmd === '--help' || cmd === '-h' ? 0 : EXIT.FAILED; }
  const known = new Set(['--json', '--no-llm', '--fast', '--deep', '--env-variants']);
  const unknown = rest.filter((a) => a.startsWith('--') && !known.has(a));
  if (unknown.length) { usage(); console.log(`\nunknown option: ${printable(unknown.join(' '))}`); return EXIT.FAILED; }
  const dir = rest.find((a) => !a.startsWith('--')) ?? '.';
  return check(dir, { json: rest.includes('--json'), llm: !rest.includes('--no-llm'), fast: rest.includes('--fast'), deep: rest.includes('--deep'), envVariants: rest.includes('--env-variants') });
}

// Run only when executed directly (tests import the pure helpers above).
// realpath, because `npm link` runs this file through a symlink named `taster`.
const invoked = (() => { try { return realpathSync(process.argv[1]); } catch { return ''; } })();
if (invoked === fileURLToPath(import.meta.url)) {
  process.exitCode = await main(process.argv.slice(2));
}
