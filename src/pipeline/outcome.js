// How the stages combine into the project's outcome. Pure: no sandbox, no files, so it is unit-tested row by row.
//
// Order of precedence, highest first (the install-only outcome() in src/cli/taster.js, extended):
//   BLOCKED  the rules judge called something MALICIOUS: the whole-project install trace, or any exercise run.
//            Or a trained (non-advisory) Jev decided BLOCK. Wins even over a failed install or run: malware often breaks the run it rides on.
//   FAILED   the check did not complete: the install failed, nothing was traced, there is no rules verdict, an
//            exercise run left no evidence, did not finish cleanly or was killed by the timeout, or a stage threw.
//            No evidence is not evidence of safety, so a broken check is never PASS (and never only REVIEW).
//   REVIEW   something a person should read first: a SUSPICIOUS rules verdict on the install or on a LOAD run, a
//            HIGH comparison finding (a claim the package broke, an injection attempt), a HIGH metadata finding,
//            or a trained Jev MANUAL_REVIEW.
//   PASS     none of the above.
//
// Decided with Petr (docs/design-taster-check.md, "The pipeline"):
//   - The explainable rules are the floor. Compare, metadata and Jev only ADD reasons; nothing here lowers a
//     rules MALICIOUS or SUSPICIOUS.
//   - Only the LOAD run (require() and wait) counts like an install script: every project that depends on the
//     package runs that code. An API run (exports called with made-up arguments) decides only when MALICIOUS,
//     because many honest APIs open a server or connect somewhere when called (esbuild.serve() listens on
//     0.0.0.0:8000; measured by Adam). Credential access, persistence and exfiltration are never an API's job, so
//     they still reach MALICIOUS.
//   - MEDIUM and LOW compare and metadata findings are reported, never decisive: UNDECLARED_NETWORK fires on
//     many honest packages with vague READMEs, and NO_REPOSITORY on most small ones.
//   - Jev decides only when it is TRAINED (`advisory === false`). While its weights are a placeholder (fit on
//     invented profiles, not real labeled runs) its probability is not evidence, so it is shown but decides
//     nothing (principle 7, "no scores until there is data"). Anything other than a literal `false` counts as
//     advisory: a malformed result must not start deciding outcomes. A missing result adds nothing.
// Package names, rules and error text in the reasons are attacker-controlled: they are carried as plain text
// and escaped where they are printed (the CLI), never here.

const VERDICT_RANK = { SAFE: 0, UNKNOWN: 1, SUSPICIOUS: 2, MALICIOUS: 3 };
const OUTCOME_RANK = { PASS: 0, REVIEW: 1, FAILED: 2, BLOCKED: 3 };
const SEVERITY_RANK = { HIGH: 0, MEDIUM: 1, LOW: 2, INFO: 3 };

/** ' with NODE_ENV=production' for a run with extra environment (--env-variants), '' otherwise. */
export const envLabel = (env) => (env && Object.keys(env).length ? ` with ${Object.entries(env).map(([k, v]) => `${k}=${v}`).join(' ')}` : '');

/**
 * The worse of several rules verdicts, as one Verdict (same contract): the worst label, every finding
 * (highest severity first, otherwise in the order given), the notes of each once. Null verdicts are skipped.
 * @param {Array<import('../verdict/types.js').Verdict|null>} verdicts
 * @returns {import('../verdict/types.js').Verdict|null}
 */
export function mergeVerdicts(verdicts) {
  const vs = verdicts.filter(Boolean);
  if (!vs.length) return null;
  const verdict = vs.reduce((w, v) => (VERDICT_RANK[v.verdict] > VERDICT_RANK[w] ? v.verdict : w), 'SAFE');
  const findings = vs.flatMap((v) => v.findings).sort((a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity]);
  return { verdict, findings, notes: [...new Set(vs.flatMap((v) => v.notes))] };
}

/**
 * The rules verdicts that DECIDE for one package: its install scripts, its load run, and any API run the
 * rules call MALICIOUS. An API run's MEDIUM/LOW findings are left out (they stay in the report, in compare and
 * in Jev's features): we called its exports with made-up arguments, and opening a server or connecting
 * somewhere is what many APIs are for (esbuild.serve() listens on 0.0.0.0:8000; measured). Credential access,
 * persistence and exfiltration are never an API's job, so HIGH still decides.
 * This is the same rule combineOutcome applies to the exercise runs, and it is the baseline Jev reads: "Jev
 * agrees with the rules" then means the rules that actually decide the outcome, not a stricter or looser set.
 * @param {{ install: import('../verdict/types.js').Verdict|null, runs?: Array<{ kind: string, verdict: import('../verdict/types.js').Verdict|null }> }} input
 */
export function decisiveRules({ install, runs = [] }) {
  return mergeVerdicts([install, ...runs.filter((r) => r.kind === 'load' || r.verdict?.verdict === 'MALICIOUS').map((r) => r.verdict)]);
}

/**
 * The one exercise run Jev reads: the worst verdict wins (a run with no verdict counts as SAFE here; the
 * outcome already FAILs it). Ties go to the template API run, which exercises the most code; a full tie keeps
 * the earlier run. Why one run: the features are a fixed-size vector, and "the worst thing it did" is the
 * question (a limit recorded in STATUS: Jev does not see the other runs).
 * @template {{ kind: string, generator: string, verdict: import('../verdict/types.js').Verdict|null }} R
 * @param {R[]} [runs]
 * @returns {R|null}
 */
export function worstExerciseRun(runs = []) {
  const rank = (r) => VERDICT_RANK[r.verdict?.verdict ?? 'SAFE'] * 10 + (r.kind === 'api' && r.generator === 'template' ? 1 : 0);
  return runs.reduce((w, r) => (!w || rank(r) > rank(w) ? r : w), null);
}

/**
 * Decide the project's outcome from every stage's result. Each reason names the stage that raised it, so the
 * report can say which stage caught what.
 *
 * @param {{ installError?: string, traced: boolean, projectVerdict: import('../verdict/types.js').Verdict|null,
 *           packages: Array<{ name: string, version: string, direct?: boolean,
 *             exercise?: { skipped?: string|null, runs: import('../exercise/types.js').RunRecord[] }|null,
 *             comparison?: import('../compare/types.js').Comparison|null,
 *             metadata?: import('../metadata/types.js').MetadataReport|null,
 *             jev?: { decision: string, pMalicious?: number, advisory?: boolean }|null,
 *             stageErrors?: Array<{ stage: string, error: string }> }> }} input
 * @returns {{ outcome: 'PASS'|'BLOCKED'|'REVIEW'|'FAILED', reasons: Array<{ outcome: string, stage: string, package: string|null, why: string }> }}
 */
export function combineOutcome({ installError, traced, projectVerdict, packages = [] }) {
  const reasons = [];
  const add = (outcome, stage, pkg, why) => reasons.push({ outcome, stage, package: pkg, why });
  const id = (p) => `${p.name}@${p.version}`;
  const rulesOf = (v) => [...new Set((v?.findings ?? []).map((f) => f.rule))].join(', ');
  // Whose scripts: 'lifecycle:<pkg>:<event>' names the package; anything else (lifecycle:unknown) is shown as is.
  const blamed = (v) => [...new Set((v?.findings ?? []).flatMap((f) => String(f.origin).split(', ')).map((o) => /^lifecycle:(.+):[^:]+$/.exec(o)?.[1] ?? o))].join(', ');

  // ---- stage 1 + 8a: the whole-project install trace ----
  if (projectVerdict?.verdict === 'MALICIOUS') add('BLOCKED', 'install', blamed(projectVerdict), `install scripts judged MALICIOUS by the rules (${rulesOf(projectVerdict)})`);
  if (projectVerdict?.verdict === 'SUSPICIOUS') add('REVIEW', 'install', blamed(projectVerdict), `install scripts judged SUSPICIOUS by the rules (${rulesOf(projectVerdict)})`);
  if (installError) add('FAILED', 'install', null, `install failed: ${installError}`);
  else if (!traced) add('FAILED', 'install', null, 'the install was not traced');
  else if (!projectVerdict) add('FAILED', 'install', null, 'no rules verdict for the install');
  else if (projectVerdict.verdict === 'UNKNOWN') add('FAILED', 'install', null, 'the rules could not judge the install (UNKNOWN)');

  for (const p of packages) {
    // ---- stage 4: the exercise runs ----
    const ex = p.exercise;
    if (!ex && p.direct) add('FAILED', 'exercise', id(p), 'no exercise result for a direct dependency (the stage produced nothing)');
    if (ex && !ex.skipped) {
      for (const r of ex.runs ?? []) {
        const run = `${r.kind === 'load' ? 'load run (require)' : `${r.generator} API program`}${envLabel(r.env)}`;
        if (r.verdict?.verdict === 'MALICIOUS') { add('BLOCKED', 'exercise', id(p), `${run} judged MALICIOUS by the rules (${rulesOf(r.verdict)})`); continue; }
        // Only a load run counts like an install script; an API run's SUSPICIOUS is left to the report and compare.
        if (r.verdict?.verdict === 'SUSPICIOUS' && r.kind === 'load') add('REVIEW', 'exercise', id(p), `${run} judged SUSPICIOUS by the rules (${rulesOf(r.verdict)})`);
        // Independent of the above: a run that left nothing, or did not finish, did not observe everything. A
        // timeout means only a blocked event loop got here, so whatever the package did after was never seen.
        if (!r.verdict) add('FAILED', 'exercise', id(p), `${run} produced no evidence${r.error ? `: ${r.error}` : ''}`);
        else if (r.verdict.verdict === 'UNKNOWN') add('FAILED', 'exercise', id(p), `${run} could not be judged (UNKNOWN)${r.outcome?.reason ? `: ${r.outcome.reason}` : ''}`);
        else if (r.outcome?.ok !== true) add('FAILED', 'exercise', id(p), `${run} did not finish cleanly${r.timedOut ? ' (timed out)' : ''}: ${r.outcome?.reason ?? r.error ?? 'no outcome recorded'}, so what the package does after that was not observed`);
      }
      if (!(ex.runs ?? []).length) add('FAILED', 'exercise', id(p), 'no exercise run happened');
    }
    // ---- a stage that crashed would otherwise leave a clean PASS, since later stages only add reasons ----
    for (const e of p.stageErrors ?? []) add('FAILED', e.stage, id(p), `the ${e.stage} stage failed: ${e.error}`);
    // ---- stage 7 compare, stage 2 metadata: HIGH only ----
    const cmpHigh = [...new Set((p.comparison?.findings ?? []).filter((f) => f.severity === 'HIGH').map((f) => f.rule))];
    if (cmpHigh.length) add('REVIEW', 'compare', id(p), `claims vs behavior: ${cmpHigh.join(', ')}`);
    const metaHigh = [...new Set((p.metadata?.findings ?? []).filter((f) => f.severity === 'HIGH').map((f) => f.rule))];
    if (metaHigh.length) add('REVIEW', 'metadata', id(p), `manifest: ${metaHigh.join(', ')}`);
    // ---- stage 8b Jev: only a trained one decides (see the header) ----
    const pj = Number.isFinite(p.jev?.pMalicious) ? ` (p=${p.jev.pMalicious.toFixed(3)})` : '';
    const jevDecides = p.jev?.advisory === false;
    if (jevDecides && p.jev.decision === 'BLOCK') add('BLOCKED', 'jev', id(p), `Jev BLOCK${pj}`);
    else if (jevDecides && p.jev.decision === 'MANUAL_REVIEW') add('REVIEW', 'jev', id(p), `Jev MANUAL_REVIEW${pj}`);
  }

  const outcome = reasons.reduce((o, r) => (OUTCOME_RANK[r.outcome] > OUTCOME_RANK[o] ? r.outcome : o), 'PASS');
  reasons.sort((a, b) => OUTCOME_RANK[b.outcome] - OUTCOME_RANK[a.outcome]);
  return { outcome, reasons };
}
