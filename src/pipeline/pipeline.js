// The whole TASTER pipeline for one project: what `taster check` runs. Orchestration only: every stage is the
// module that built it, called through its own contract, and nothing here changes a stage's output.
//
//   1 install (whole tree, sandbox, scripts traced) ─► 6 normalize ─► 8a rules (whole project)   [as before]
//   for every installed package:
//     2 metadata (its package.json)                                   no execution, all packages
//     3 claims   (its files, model or static; policy in policy.js)    no execution, host-side reads
//   for every DIRECT dependency (what the developer's code will require):
//     4 exercise (load run, template API run, model API run)          sandbox, traced (src/exercise/runs.js)
//   for every installed package:
//     7 compare  (its claims vs ITS install scripts + ITS exercise runs)
//     8b Jev     all of the above in one learned judgment, with the rules that decide as the floor. ADVISORY while
//                its weights are a placeholder: shown in the report, ignored by combineOutcome (outcome.js)
//   ─► combineOutcome(): PASS / BLOCKED / REVIEW / FAILED, with the stage that decided it (outcome.js)
//
// Why per package and not per project: claims, metadata and compare are about ONE package's story and behavior.
// The install trace already says which package's script did what (origin 'lifecycle:<pkg>:<event>'), so each
// package is compared only with its own scripts. 'lifecycle:unknown' belongs to nobody we can name; it stays in
// the whole-project rules verdict, which is judged and printed exactly as before (fail loud).
//
// A stage that throws for one package is that package's stageError (FAILED), never a note a reader can miss:
// compare, metadata and the rest only ADD reasons, so a crashed stage would otherwise leave a clean PASS.
import { existsSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { normalizeTrace } from '../trace/normalize.js';
import { readRegularFile } from '../trace/safe-read.js';
import { installOutcome, judge } from '../verdict/verdict.js';
import { checkMetadata } from '../metadata/metadata.js';
import { extractClaims } from '../claims/claims.js';
import { lifecycleOf } from '../claims/static.js';
import { exerciseRuns } from '../exercise/runs.js';
import { llmWanted } from '../exercise/llm-generator.js';
import { compareClaims } from '../compare/compare.js';
import { spentUsd } from '../llm/claude.js';
import { directDependencies, filterEvidence, listPackages, ownScripts, scriptNamesOf } from './packages.js';
import { jevJudge } from '../jev/jev.js';
import { combineOutcome, decisiveRules, mergeVerdicts, worstExerciseRun } from './outcome.js';
import { pool, wantsLlmClaims } from './policy.js';

const DEFAULT_CONCURRENCY = 4;
// --env-variants: extra load runs, each with one environment a real deployment has and a one-shot analysis
// usually does not (red-team #16: a payload that fires only when NODE_ENV=production).
export const ENV_VARIANTS = [{ NODE_ENV: 'production' }];

const elapsed = (t0) => Date.now() - t0;
const msg = (e) => (e instanceof Error ? e.message : String(e));

/**
 * Check a project: install its tree in the sandbox and run every stage over what was installed.
 *
 * @param {string} dir   the project directory (package.json, ideally package-lock.json)
 * @param {Object} [opts]
 * @param {boolean} [opts.llm]        false = --no-llm: static claims and template programs only. Otherwise the model
 *                                    is used when a key (or an injected client) is available; the notes say when not.
 * @param {boolean} [opts.fast]       skip stage 4 (install-time check only)
 * @param {boolean} [opts.deep]       model claims for every installed package, not only direct + scripted ones
 * @param {boolean} [opts.envVariants] one more load run per direct dependency per ENV_VARIANTS entry (~1-2 s each)
 * @param {number}  [opts.concurrency] parallel model calls for claims (default 4)
 * @param {any}     [opts.client] @param {string} [opts.ledger] @param {string} [opts.model] @param {() => boolean} [opts.available]
 *                                    the model client and its ledger/model/key check (tests inject these)
 * @param {any}     [opts.sandbox]  stand-in for the MXC SDK for the exercise runs (tests only)
 * @param {(line: string, meta?: { step: string }) => void} [opts.progress]  one line per stage as it starts; `meta.step` names the stage for the short output (install, metadata, claims, exercise, compare, judge)
 * @param {(pkg: { name: string, version: string }, run: object) => void} [opts.onRun]  (the run in the report's shape)
 *                                    called as each exercise run finishes (live -v lines)
 * @param {Object} [opts.deps]        tests only: replace installPackage, exerciseRuns, checkMetadata, extractClaims, compareClaims, jevJudge
 * @returns {Promise<Object>}  the report (see finish()). Throws when the project cannot be prepared (no
 *                             package.json, an unsupported dependency source): the caller reports FAILED.
 */
export async function checkProject(dir, opts = {}) {
  const { fast = false, deep = false, envVariants = false, concurrency = DEFAULT_CONCURRENCY, client, ledger, model, sandbox, available, onRun } = opts;
  // install.js loads the MXC SDK as soon as it is imported, so it is imported only when it is really used:
  // a test that injects its own installPackage never needs the SDK.
  const deps = { installPackage: opts.deps?.installPackage ?? (await import('../install/install.js')).installPackage, exerciseRuns, checkMetadata, extractClaims, compareClaims, jevJudge, ...opts.deps };
  const want = opts.llm === false ? { use: false, why: 'LLM disabled by option' } : llmWanted({ llm: opts.llm, client, available });
  const llm = want.use;
  const progress = opts.progress ?? (() => {});
  const t0 = Date.now();
  const timings = {};
  const notes = [];
  const llmCalls = [];
  const ledgerBefore = spentUsd(ledger);
  if (opts.llm !== false && !llm) notes.push(`LLM stages off: ${want.why}; static claims and template programs only`);

  // ---- stage 1 install, 6 normalize, 8a rules: exactly the install-only check -------------------------------
  progress('stage 1  installing the whole tree in the sandbox (offline, install scripts traced)', { step: 'install' });
  let t = Date.now();
  const install = await deps.installPackage({ source: { kind: 'project', dir } });
  const workDir = dirname(install.installDir);
  let installEvidence = null, projectVerdict = null;
  if (install.trace) {
    try {
      installEvidence = normalizeTrace(readRegularFile(install.trace), {
        lifecycle: install.lifecycle, traceScope: 'scripts', scriptsRun: install.scriptsRun, workDir,
        installDir: install.installDir, nodePrefix: dirname(dirname(process.execPath)), source: 'install',
      });
      // With the install result, judge() also checks the trace's integrity (RT-7, src/trace/integrity.js): a
      // script npm announced whose log is gone (TRACE_MISSING) or a log with a NUL hole (TRACE_TAMPERED) is HIGH.
      projectVerdict = judge(installEvidence, installOutcome(install));
      writeFileSync(join(workDir, 'evidence.json'), JSON.stringify(installEvidence, null, 2));
      writeFileSync(join(workDir, 'verdict.json'), JSON.stringify(projectVerdict, null, 2));
    } catch (e) {
      installEvidence = null; projectVerdict = null;
      notes.push(`the install trace could not be read: ${msg(e)}`);
    }
  }
  timings.install = elapsed(t);

  const base = { project: install.package, workDir, install, installEvidence, projectVerdict, notes, llmCalls, timings };
  if (install.error || !installEvidence) {
    // Nothing more can be judged honestly on a tree that did not install. The rules verdict (if any) still
    // counts: a MALICIOUS script that broke the install is BLOCKED.
    const { outcome, reasons } = combineOutcome({ installError: install.error, traced: Boolean(installEvidence), projectVerdict, packages: [] });
    notes.push('stages 2-8b were not run: the install did not complete');
    timings.total = elapsed(t0);
    return finish({ ...base, packages: [], outcome, reasons, ledgerBefore, ledger });
  }

  // ---- which packages, which are direct, whose scripts ran ------------------------------------------------
  const direct = directDependencies(install.manifest);
  const scripted = new Map();
  for (const s of install.scriptsRun) if (s.package) scripted.set(s.package, [...(scripted.get(s.package) ?? []), s.event]);
  const pkgs = listPackages(install.installDir).map((p) => ({
    ...p,
    direct: p.topLevel && direct.has(p.name),
    group: p.topLevel ? direct.get(p.name) ?? null : null,
    scriptNames: scriptNamesOf(p),
    scriptsRan: [...new Set(scriptNamesOf(p).flatMap((n) => scripted.get(n) ?? []))],
    // A stage that threw (or could not run) for this package; combineOutcome makes each one FAILED.
    stageErrors: p.manifestError ? [{ stage: 'metadata', error: `${p.manifestError} (deleted or rewritten by an install script?), so its metadata and claims are incomplete` }] : [],
  }));
  const versionsOf = new Map();
  for (const p of pkgs) for (const n of p.scriptNames) versionsOf.set(n, (versionsOf.get(n) ?? 0) + 1);
  for (const [name] of scripted) {
    if ((versionsOf.get(name) ?? 0) > 1) notes.push(`${name} is the name of more than one installed package (versions or aliases); its install scripts are attributed to all of them (npm reports the script's manifest name, not its version or path)`);
  }
  const id = (p) => `${p.name}@${p.version}`;

  // ---- stage 2 metadata: every package, no execution ----------------------------------------------------
  progress(`stage 2  metadata checks on ${pkgs.length} packages`, { step: 'metadata' });
  t = Date.now();
  for (const p of pkgs) {
    try { p.metadata = deps.checkMetadata(p.manifest, { hasBindingGyp: existsSync(join(p.dir, 'binding.gyp')) }); }
    catch (e) { p.metadata = null; p.stageErrors.push({ stage: 'metadata', error: msg(e) }); notes.push(`metadata for ${id(p)} failed: ${msg(e)}`); }
  }
  timings.metadata = elapsed(t);

  // ---- stage 3 claims and stage 4 exercise run side by side ------------------------------------------------
  // Claims are host-side reads plus model calls; the exercise runs are sandbox runs. They do not depend on each
  // other, so they overlap. Their timings are each stage's own wall time (they add up to more than the total).
  const llmClaimsFor = pkgs.filter((p) => wantsLlmClaims({ direct: p.direct, scriptRan: p.scriptsRan.length > 0 }, { llm, deep }));
  progress(`stage 3  claims for ${pkgs.length} packages (${llmClaimsFor.length} by the model, ${pkgs.length - llmClaimsFor.length} static)`, { step: 'claims' });
  const claimsStage = (async () => {
    const t3 = Date.now();
    await pool(pkgs, concurrency, async (p) => {
      try {
        p.claims = await deps.extractClaims(p.dir, { llm: llmClaimsFor.includes(p), client, ledger, model, withUsage: true });
      } catch (e) {
        // extractClaims falls back to static on model trouble; a throw here is a bug, kept visible.
        p.claims = null;
        p.stageErrors.push({ stage: 'claims', error: msg(e) });
        notes.push(`claims for ${id(p)} failed: ${msg(e)}`);
      }
      if (p.claims?._llm) llmCalls.push({ stage: 'claims', package: id(p), model: p.claims.model, usd: p.claims._llm.usd, ms: p.claims._llm.ms });
    });
    timings.claims = elapsed(t3);
  })();

  const toExercise = fast ? [] : pkgs.filter((p) => p.direct);
  if (fast) notes.push('--fast: stage 4 skipped, so behavior on require() was NOT checked');
  const exerciseStage = (async () => {
    const t4 = Date.now();
    if (!toExercise.length) { timings.exercise = 0; return; }
    progress(`stage 4  exercising ${toExercise.length} direct dependencies (load${envVariants ? ', load with NODE_ENV=production' : ''}, template${llm ? ', model-written' : ''} programs; sandboxed, traced)`, { step: 'exercise' });
    // An InstallResult for "this dependency, inside the project's install": same scratch directory and
    // node_modules (so require() resolves exactly as in the project). The package name AND the manifest name are
    // the folder name, because that is what require() resolves and what the exercise generator checks them
    // against; an alias (manifest name differs from the folder) would otherwise never get its model program.
    const irFor = (p) => ({ ...install, package: { name: p.name, version: p.version, sha256: '' }, manifest: { ...p.manifest, name: p.name }, lifecycle: lifecycleOf(p.manifest) });
    // Sequential: the runs share one scratch directory and its run numbering.
    for (const p of toExercise) {
      try {
        const out = await deps.exerciseRuns(irFor(p), {
          llm, client, ledger, model, available, sandbox, envVariants: envVariants ? ENV_VARIANTS : [],
          onRun: onRun ? (r) => onRun({ name: p.name, version: p.version }, reportRun(r)) : undefined,
        });
        const reply = out.modelReply;
        p.exercise = { skipped: null, runs: out.runs, verdict: mergeVerdicts(out.runs.map((r) => r.verdict)), notes: out.notes,
          // What the model wrote, also when the filter rejected it (that text is only ever shown, never run).
          modelReply: reply ? { program: reply.program, rationale: reply.rationale, callsPlanned: reply.callsPlanned, safety: reply.safety ?? null, model: reply.model ?? null } : null };
        if (reply && typeof reply.usd === 'number') llmCalls.push({ stage: 'exercise', package: id(p), model: reply.model, usd: reply.usd, ms: reply.ms });
      } catch (e) {
        p.exercise = { skipped: 'the exercise stage failed (see stage errors)', runs: [], verdict: null, notes: [], modelReply: null };
        p.stageErrors.push({ stage: 'exercise', error: msg(e) });
        notes.push(`exercise for ${id(p)} failed: ${msg(e)}`);
      }
    }
    timings.exercise = elapsed(t4);
  })();
  await Promise.all([claimsStage, exerciseStage]);
  for (const p of pkgs) if (!p.exercise) p.exercise = { skipped: fast ? '--fast' : 'not a direct dependency', runs: [], verdict: null, notes: [], modelReply: null };

  // ---- stage 7 compare, per package ---------------------------------------------------------------------------
  // Each package is compared with its OWN install scripts and its own exercise runs. The exercise runs go in
  // tagged with the program that ran, so a behavior only the model-written program reached is named as such.
  progress("stage 7  comparing each package's claims with what it did", { step: 'compare' });
  t = Date.now();
  for (const p of pkgs) {
    p.installEvidence = filterEvidence(installEvidence, ownScripts(p.scriptNames));
    const entries = [p.installEvidence, ...p.exercise.runs.filter((r) => r.result.evidence).map((r) => ({ evidence: r.result.evidence, program: r.generator === 'llm' ? 'model' : 'template' }))];
    try { p.comparison = deps.compareClaims(p.claims, entries, { package: { name: p.name, version: p.version } }); }
    catch (e) { p.comparison = null; p.stageErrors.push({ stage: 'compare', error: msg(e) }); notes.push(`compare for ${id(p)} failed: ${msg(e)}`); }
  }
  timings.compare = elapsed(t);

  // ---- what the rules say about each package, for its row in the report (display: the decision is combineOutcome's)
  for (const p of pkgs) {
    // An integrity finding that names this package's own script (TRACE_MISSING) belongs to it too.
    // TRACE_TAMPERED names no package and stays project-wide.
    const own = ownScripts(p.scriptNames);
    const ownIntegrity = (projectVerdict?.findings ?? []).filter((f) => /^TRACE_/.test(f.rule) && own(f.origin));
    try {
      p.rules = {
        install: mergeVerdicts([judge(p.installEvidence, { ok: true }), ownIntegrity.length ? { verdict: 'MALICIOUS', findings: ownIntegrity, notes: [] } : null]),
        exercise: p.exercise.verdict,
      };
    } catch (e) { p.rules = { install: null, exercise: p.exercise.verdict }; p.stageErrors.push({ stage: 'rules', error: msg(e) }); }
  }

  // ---- stage 8b Jev, per package ------------------------------------------------------------------------------
  // Its own loop and timing, after every package has its rules and comparison. Jev reads the rules that DECIDE
  // (decisiveRules: install scripts, the load run, any MALICIOUS API run), so "agrees with the rules" means the
  // same rules combineOutcome uses, and one exercise trace: the worst run's (worstExerciseRun).
  progress('stage 8b Jev: one learned judgment per package (advisory until it is trained on real data)', { step: 'judge' });
  t = Date.now();
  for (const p of pkgs) {
    try {
      p.jev = deps.jevJudge({
        installEvidence: p.installEvidence, exerciseEvidence: worstExerciseRun(p.exercise.runs)?.result.evidence ?? undefined,
        metadata: p.metadata, claims: p.claims ?? undefined, comparison: p.comparison,
        rulesVerdict: decisiveRules({ install: p.rules.install, runs: p.exercise.runs }),
        // Which package this judgment is for: Jev ignores it, the evaluation runner uses it to pick out the one
        // package under test (its input has no name of its own).
      }, { package: { name: p.name, version: p.version } });
    } catch (e) {
      // A Jev that crashed must not leave a clean PASS: it only ever adds reasons, so the crash is FAILED.
      p.jev = null;
      p.stageErrors.push({ stage: 'jev', error: msg(e) });
      notes.push(`Jev failed for ${id(p)}: ${msg(e)}`);
    }
  }
  timings.jev = elapsed(t);

  const { outcome, reasons } = combineOutcome({ installError: install.error, traced: true, projectVerdict, packages: pkgs });
  timings.total = elapsed(t0);
  return finish({ ...base, packages: pkgs, outcome, reasons, ledgerBefore, ledger });
}

/** Shape the report: plain JSON, big traces left on disk with their paths. */
/** A run as the report stores it. The live `onRun` lines use the same shape, so what is printed while the check
 *  runs and what report.json holds cannot drift apart. */
function reportRun(r) {
  return {
    kind: r.kind, generator: r.generator, env: r.env, model: r.result.program.model, verdict: r.verdict, outcome: r.outcome, timedOut: r.timedOut,
    error: r.error, notes: r.notes, run: r.result.run, trace: r.result.trace, program: r.result.program.source, stdoutTail: r.result.output.stdout.slice(-2000),
  };
}

function finish({ project, workDir, install, installEvidence, projectVerdict, packages, outcome, reasons, notes, llmCalls, timings, ledgerBefore, ledger }) {
  const usd = llmCalls.reduce((s, c) => s + (c.usd ?? 0), 0);
  const ledgerUsd = Math.max(0, spentUsd(ledger) - ledgerBefore);
  const report = {
    outcome,
    reasons,
    project,
    workDir,
    install: {
      packages: install.installedPackages.length, scriptsRun: install.scriptsRun, run: install.run,
      warnings: install.warnings, error: install.error ?? null, verdict: projectVerdict,
      evidence: installEvidence ? join(workDir, 'evidence.json') : null,
      stderrTail: install.error ? install.output.stderr.trim().split('\n').slice(-6).join('\n') : '',
    },
    packages: packages.map((p) => ({
      name: p.name, version: p.version, scriptNames: p.scriptNames, paths: p.paths, direct: p.direct, group: p.group, scriptsRan: p.scriptsRan,
      metadata: p.metadata, claims: p.claims,
      exercise: {
        skipped: p.exercise.skipped, verdict: p.exercise.verdict, notes: p.exercise.notes, modelReply: p.exercise.modelReply,
        runs: p.exercise.runs.map(reportRun),
      },
      rules: p.rules, stageErrors: p.stageErrors, comparison: p.comparison, jev: p.jev ?? null,
    })),
    timings,
    llm: { calls: llmCalls, usd, ledgerUsd },
    notes,
  };
  try { writeFileSync(join(workDir, 'report.json'), JSON.stringify(report, null, 2)); } catch { /* best effort */ }
  return report;
}
