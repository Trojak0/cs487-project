// What `taster check` prints. Pure functions over the report from checkProject(): no I/O, no colour, so every
// row, headline and escape is a unit test. Everything that comes from a package (names, versions, script events,
// finding summaries, notes, errors, the model's program, the program's output, install stderr) is attacker-
// controlled, so nothing is printed without passing through `printable` (design principle 5).
import { join } from 'node:path';
import { renderJev } from '../jev/jev.js';
import { envLabel } from '../pipeline/outcome.js';

/** Printable ASCII only, so a hostile name cannot inject terminal escape sequences or hide text. */
export const printable = (s) => String(s).replace(/[^\x20-\x7e]/g, (c) => `\\x${c.charCodeAt(0).toString(16).padStart(2, '0')}`);

const P = (s) => printable(s ?? '');
const clip = (s, n) => { const t = String(s ?? ''); return t.length > n ? `${t.slice(0, n - 3)}...` : t; };
const secs = (ms) => `${((Number(ms) || 0) / 1000).toFixed(1)}s`;
const arr = (x) => (Array.isArray(x) ? x : []);

const SHORT = { SAFE: 'SAFE', SUSPICIOUS: 'SUSP', MALICIOUS: 'MAL' };
const SEV = { HIGH: 0, MEDIUM: 1, LOW: 2, INFO: 3 };
const worstSeverity = (fs) => arr(fs).reduce((w, f) => (w === null || SEV[f?.severity] < SEV[w] ? f.severity : w), null);
const sevShort = (s) => ({ HIGH: 'HIGH', MEDIUM: 'MED', LOW: 'LOW' }[s] ?? 'ok');
/** Metadata findings worth a column: LOW and above (INFO, like "has an install script", is a fact, not a finding). */
const metaFindings = (p) => arr(p.metadata?.findings).filter((f) => f?.severity !== 'INFO');

// Worst-last, so a reduce keeps the worst. A run with no evidence is FAIL; MAL outranks it because BLOCKED wins.
const CELL_RANK = ['SAFE', 'SUSP', 'UNK', 'FAIL', 'MAL'];
const cellOf = (run) => (!run.verdict ? 'FAIL' : SHORT[run.verdict.verdict] ?? 'UNK');
const worstCell = (runs) => runs.map(cellOf).reduce((w, c) => (CELL_RANK.indexOf(c) > CELL_RANK.indexOf(w) ? c : w));

// Jev's decision in one word. '~' marks an ADVISORY result (placeholder weights): shown, but it decides nothing.
// Only a literal `advisory: false` drops the mark, the same rule combineOutcome applies.
const JEV_SHORT = { ALLOW: 'ALLOW', MANUAL_REVIEW: 'REVIEW', BLOCK: 'BLOCK' };
const jevCell = (p) => {
  if (arr(p.stageErrors).some((e) => e?.stage === 'jev')) return 'ERROR';
  if (!p.jev || typeof p.jev !== 'object') return '-';
  return `${JEV_SHORT[p.jev.decision] ?? '?'}${p.jev.advisory === false ? '' : '~'}`;
};
const hasJev = (p) => Boolean(p.jev) || arr(p.stageErrors).some((e) => e?.stage === 'jev');
// The notes that explain a decision (a floor override, a disagreement with the rules); the boilerplate
// ("advisory", "placeholder", "missing stage") is left to -v so it does not repeat on every package.
const JEV_DECISION_NOTE = /^(override|placeholder weights: Jev says)/;

/** The per-package table cells. */
export function packageRow(p) {
  const rulesInstall = p.rules?.install;
  // '-' only when nothing ran AND the rules found nothing: a script whose trace was deleted (TRACE_MISSING) is
  // not in scriptsRan and must not look like a package without install scripts.
  const install = arr(p.scriptsRan).length || arr(rulesInstall?.findings).length ? SHORT[rulesInstall?.verdict] ?? '?' : '-';
  const ex = p.exercise ?? {};
  const runs = arr(ex.runs);
  let exercise = '-';
  if (arr(p.stageErrors).some((e) => e?.stage === 'exercise')) exercise = 'ERROR';
  else if (ex.skipped === '--fast') exercise = 'skipped';
  else if (runs.length) {
    // With --env-variants there is one load run per environment: show the worst.
    const loads = runs.filter((r) => r.kind === 'load');
    // One slot per kind of run, so a verdict is never credited to the wrong program: the model's program is code
    // the MODEL wrote, the template is ours, and they can disagree (that is the point of running both).
    const slot = (list) => (list.length ? worstCell(list) : '-');
    const api = runs.filter((r) => r.kind === 'api');
    exercise = [slot(loads), slot(api.filter((r) => r.generator !== 'llm')), slot(api.filter((r) => r.generator === 'llm'))].join('/');
  }
  const metadata = sevShort(worstSeverity(metaFindings(p)));
  const claims = `${P(p.claims?.extractor ?? 'none')} ${sevShort(worstSeverity(p.comparison?.findings))}`;
  const kind = p.group === 'devDependencies' ? ' (dev)' : p.direct ? ' (dep)' : '';
  return { name: `${P(p.name)}@${P(p.version)}${kind}`, install, exercise, metadata, claims, jev: jevCell(p) };
}

/** Does this package need a details section? Any finding from any stage, a run without evidence, a stage error, or
 *  a Jev REVIEW/BLOCK (advisory or not: a person should see where the learned judge is uneasy). */
export function hasFindings(p) {
  return Boolean(arr(p.rules?.install?.findings).length
    || arr(p.exercise?.runs).some((r) => !r.verdict || arr(r.verdict.findings).length || r.error)
    || arr(p.comparison?.findings).length
    || metaFindings(p).some((f) => f.severity !== 'LOW')
    || arr(p.stageErrors).length
    || (p.jev && typeof p.jev === 'object' && p.jev.decision !== 'ALLOW'));
}

const fmtFinding = (f) => `[${P(f?.severity)}] ${P(f?.rule)}: ${P(clip(f?.summary, 220))}`;
const runLabel = (r, word) => (r.kind === 'load' ? 'load run (require)' : `${word(r)} API program${r.model ? ` (${P(r.model)})` : ''}`) + P(envLabel(r.env));
const verdictText = (r) => (r.verdict ? P(r.verdict.verdict) + (r.timedOut ? ' (timed out)' : '') : `NO EVIDENCE${r.error ? `: ${P(r.error)}` : ''}`);

/** One live line per finished run (-v while the check is running). */
export function runLine(p, r) {
  const label = r.kind === 'load' ? `load run (require)${P(envLabel(r.env))}` : `${P(r.generator)} API program${r.model ? ` (${P(r.model)})` : ''}${P(envLabel(r.env))}`;
  return `${P(p.name)}@${P(p.version)}  ${label}  ${verdictText(r)}  ${secs(r.run?.durationMs)}`;
}

/**
 * A program's text for the terminal: at most `maxLines` lines of at most `width` characters, tabs and CRs tidied,
 * every character escaped. Returns how many lines were left out so the caller can say so.
 * @returns {{ lines: string[], omitted: number }}
 */
export function programLines(src, { maxLines = 60, width = 200 } = {}) {
  if (typeof src !== 'string' || !src) return { lines: [], omitted: 0 };
  const all = src.split(/\r?\n/);
  if (all.length && all[all.length - 1] === '') all.pop();
  const lines = all.slice(0, maxLines).map((l) => clip(printable(l.replace(/\t/g, '  ')), width));
  return { lines, omitted: Math.max(0, all.length - maxLines) };
}

/** The "LLM stages" line shown before a check starts: whether the model is on, and what leaves the machine. */
export function llmLine(decision, { model, asked } = {}) {
  if (decision?.use) return `LLM stages: ON (${P(model)}). Package files (README, manifest, entry points) are sent to the API to write claims and test programs; pass --no-llm to keep everything on this machine.`;
  const why = asked ? '--no-llm' : P(decision?.why ?? 'off');
  return `LLM stages: off (${why}); static claims and template test programs only.`;
}

const MARKER = /TASTER_EXERCISE_SUMMARY/;

/** Jev's full reasoning for -v, from renderJev (feature names are ours). A malformed result must not break the report. */
function jevDetail(r, log) {
  const shown = r.packages.filter((p) => p.jev && typeof p.jev === 'object');
  if (!shown.length) return;
  log('');
  log('Jev detail (-v): the learned judge, every package. ADVISORY results are shown but do not decide the outcome.');
  for (const p of shown) {
    log('');
    log(`  ${P(p.name)}@${P(p.version)}`);
    let text;
    try { text = renderJev(p.jev); } catch { text = 'JEV: (the result could not be read)'; }
    for (const l of String(text).split('\n')) log(`    ${P(clip(l, 240))}`);
  }
}

function exerciseDetail(r, log) {
  const shown = r.packages.filter((p) => arr(p.exercise?.runs).length || p.exercise?.modelReply);
  if (!shown.length) return;
  log('');
  log('Exercise detail (-v): every run, clean or not. The test programs are written by TASTER (or its model), not by the package.');
  const reportPath = P(join(String(r.workDir ?? ''), 'report.json'));
  const block = (prefix, { lines, omitted }, tail) => {
    for (const l of lines) log(`    ${prefix} ${l}`);
    if (omitted) log(`    ... ${omitted} more line(s)${tail ?? ''}`);
  };
  for (const p of shown) {
    log('');
    log(`  ${P(p.name)}@${P(p.version)}`);
    const ex = p.exercise;
    for (const run of arr(ex.runs)) {
      const label = runLabel(run, (x) => (x.generator === 'llm' ? 'model' : 'template'));
      log(`    ${label.padEnd(44)}  ${verdictText(run).padEnd(10)}  ${secs(run.run?.durationMs).padEnd(6)}  exit ${P(run.run?.exitCode ?? '?')}`);
      for (const n of arr(run.notes)) log(`      note: ${P(clip(n, 200))}`);
      const out = programLines(String(run.stdoutTail ?? '').split('\n').filter((l) => !MARKER.test(l)).join('\n'), { maxLines: 8 });
      if (out.lines.length) {
        log('      program output (last lines):');
        block('>', out);
      }
    }
    const m = ex.modelReply;
    if (m) {
      const rejected = m.safety && m.safety.ok === false;
      log(rejected ? "    model program NOT run (rejected by the static filter). This is THE MODEL'S PROGRAM, not the package's code:" : "    THE MODEL'S PROGRAM (not the package's code):");
      for (const pr of arr(m.safety?.problems)) log(`      problem: ${P(pr?.rule)} (${P(clip(pr?.detail, 160))})`);
      block('|', programLines(m.program), `; full text in ${reportPath}`);
      if (m.rationale) log(`    rationale: ${P(clip(m.rationale, 300))}`);
      if (arr(m.callsPlanned).length) log(`    calls planned: ${P(clip(arr(m.callsPlanned).join(', '), 300))}`);
    }
  }
}

/**
 * The whole human-readable report, as lines (no line contains a newline or a non-printable character).
 * @param {Object} r  the report from checkProject()
 * @param {{ fast?: boolean, verbose?: boolean }} [o]
 * @returns {string[]}
 */
export function renderReport(r, o = {}) {
  const out = [];
  const log = (s = '') => out.push(s);
  const inst = r.install ?? {};
  const t = r.timings ?? {};
  const pkgs = arr(r.packages);
  const iFindings = arr(inst.verdict?.findings);

  log('');
  log(`${P(inst.packages)} packages installed (stage 1 took ${secs(t.install)}), lockfile sha256 ${P(String(r.project?.sha256 ?? '').slice(0, 12))}...`);
  const untraced = iFindings.filter((f) => f.rule === 'TRACE_MISSING').length;
  const ran = arr(inst.scriptsRun);
  if (untraced) log(`${untraced} install script(s) ran with no trace left (TRACE_MISSING: the log was deleted); see the findings below.`);
  else if (!ran.length) log('No install scripts ran, so nothing executed at install time.');
  else log(`${ran.length} install script(s) ran: ${ran.map((s) => P(`${s.package ?? 'unknown'} ${s.event ?? ''}`.trim())).join(', ')}`);
  if (inst.verdict) log(`Install-time rules verdict for the whole tree (what \`taster check --fast\` decides on): ${P(inst.verdict.verdict)}`);

  // Install-script findings that belong to no installed package ('lifecycle:unknown', or the project's own
  // scripts), plus every origin a package's rules already show: fail loud, never drop a finding for a missing label.
  const owned = new Set([
    ...pkgs.flatMap((p) => arr(p.scriptNames ?? [p.name]).flatMap((n) => arr(p.scriptsRan).map((e) => `lifecycle:${n}:${e}`))),
    ...pkgs.flatMap((p) => arr(p.rules?.install?.findings).map((f) => f.origin)),
  ]);
  const loose = iFindings.filter((f) => !owned.has(f.origin));
  if (loose.length) {
    log('');
    log('Install-script findings not tied to an installed package:');
    for (const f of loose) log(`  ${P(f.origin)}  ${fmtFinding(f)}`);
  }

  if (pkgs.length) {
    const rows = pkgs.map(packageRow);
    const head = { name: 'PACKAGE', install: 'INSTALL', exercise: 'EXERCISE', metadata: 'META', claims: 'CLAIMS/CMP' };
    const showJev = pkgs.some(hasJev);
    if (showJev) head.jev = 'JEV';
    const cols = ['name', 'install', 'exercise', 'metadata', 'claims', ...(showJev ? ['jev'] : [])];
    const width = Object.fromEntries(cols.map((c) => [c, Math.min(c === 'name' ? 44 : 16, Math.max(head[c].length, ...rows.map((x) => x[c].length)))]));
    const line = (x) => cols.map((c) => clip(x[c], width[c]).padEnd(width[c])).join('  ').trimEnd();
    log('');
    log(line(head));
    for (const x of rows) log(line(x));
    log('  INSTALL: rules on its own install scripts (- none ran). EXERCISE: load run (require) / template API program / model-written API program (- did not run).');
    log('  META: worst metadata finding. CLAIMS/CMP: extractor and worst claims-vs-behavior finding.');
    if (showJev) log('  JEV: the learned judge (ALLOW / REVIEW / BLOCK). ~ = advisory: shown, but it does not decide the result (its weights are a placeholder).');
  }

  for (const p of pkgs.filter(hasFindings)) {
    log('');
    log(`${P(p.name)}@${P(p.version)}  ${p.direct ? P(p.group ?? 'dependency') : 'transitive'}${arr(p.scriptsRan).length ? `; ran ${P(arr(p.scriptsRan).join(', '))}` : ''}`);
    if (arr(p.rules?.install?.findings).length) {
      log(`  install    rules ${P(p.rules.install.verdict)}`);
      for (const f of p.rules.install.findings) log(`             ${fmtFinding(f)}`);
    }
    for (const run of arr(p.exercise?.runs)) {
      if (run.verdict && !arr(run.verdict.findings).length) continue; // a clean run is not listed (-v lists it)
      const advisory = run.kind === 'api' && run.verdict?.verdict === 'SUSPICIOUS' ? '  (reported; only MALICIOUS decides for an API run)' : '';
      log(`  exercise   ${runLabel(run, (x) => P(x.generator))}: ${verdictText(run)}${advisory}`);
      for (const f of arr(run.verdict?.findings)) log(`             ${fmtFinding(f)}`);
    }
    for (const n of arr(p.exercise?.notes)) log(`  exercise   note: ${P(clip(n, 200))}`);
    if (arr(p.comparison?.findings).length) {
      log(`  compare    claims (${P(p.claims?.extractor ?? 'none')}) vs behavior`);
      for (const f of p.comparison.findings) log(`             ${fmtFinding(f)}`);
    }
    for (const n of arr(p.comparison?.notes)) log(`  compare    note: ${P(clip(n, 200))}`);
    const mf = metaFindings(p);
    if (mf.length) {
      log('  metadata');
      for (const f of mf) log(`             ${fmtFinding(f)}`);
    }
    if (p.jev && typeof p.jev === 'object' && p.jev.decision !== 'ALLOW') {
      const j = p.jev;
      log(`  jev        ${P(j.decision)} (${j.advisory === false ? 'trained: decides' : 'advisory: shown, does not decide'}); p(malicious) ${Number.isFinite(j.pMalicious) ? j.pMalicious.toFixed(3) : '?'}, rules baseline ${P(j.rules?.verdict ?? '?')}`);
      for (const n of arr(j.notes).filter((x) => JEV_DECISION_NOTE.test(String(x)))) log(`             ${P(clip(n, 240))}`);
    }
    for (const e of arr(p.stageErrors)) log(`  ${P(e?.stage).padEnd(10)} stage failed: ${P(clip(e?.error, 300))}`);
  }

  if (o.verbose) { exerciseDetail({ ...r, packages: pkgs }, log); jevDetail({ ...r, packages: pkgs }, log); }

  if (arr(r.reasons).length) {
    log('');
    log('Why:');
    for (const x of r.reasons) log(`  ${P(x.outcome).padEnd(7)}  stage ${P(x.stage).padEnd(8)} ${x.package ? `${P(x.package)}: ` : ''}${P(clip(x.why, 200))}`);
  }

  if (inst.error) {
    log('');
    log(`install error: ${P(inst.error)}`);
    for (const l of String(inst.stderrTail ?? '').split('\n')) if (l) log(P(l));
  }
  for (const n of [...arr(inst.verdict?.notes), ...arr(inst.warnings), ...arr(r.notes)]) log(`note: ${P(clip(n, 300))}`);

  log('');
  log(`time: install ${secs(t.install)}, metadata ${secs(t.metadata)}, claims ${secs(t.claims)}, exercise ${secs(t.exercise)} (claims and exercise overlap), compare ${secs(t.compare)}${t.jev === undefined ? '' : `, jev ${secs(t.jev)}`}; total ${secs(t.total)}`);
  const l = r.llm ?? {};
  log(`LLM: ${arr(l.calls).length} call(s), $${(Number(l.usd) || 0).toFixed(4)} (ledger delta $${(Number(l.ledgerUsd) || 0).toFixed(4)})`);
  log(`report: ${P(join(String(r.workDir ?? ''), 'report.json'))}`);
  if (o.fast) log('limit: --fast checks what runs at INSTALL time only; code that misbehaves when imported was not exercised.');
  else log('limit: only direct dependencies are exercised, with made-up arguments; time-, environment- or sandbox-gated behavior can stay hidden.');
  const headline = {
    PASS: `RESULT: PASS     nothing suspicious at install time${o.fast ? '' : ' or on require()'}. Safe to run: npm ci`,
    BLOCKED: 'RESULT: BLOCKED  a dependency behaved maliciously. Do not install.',
    REVIEW: 'RESULT: REVIEW   something needs a person: read the findings above before installing.',
    FAILED: 'RESULT: FAILED   the check could not complete, so this is NOT a pass.',
  }[r.outcome] ?? 'RESULT: FAILED   the check could not complete, so this is NOT a pass.';
  log('');
  log(headline);
  return out;
}
