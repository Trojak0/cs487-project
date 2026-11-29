// The whole TASTER pipeline for one project: what `taster check` runs. Orchestration only: every stage is the
// module that built it, called through its own contract, and nothing here changes a stage's output.
//
//   1 install (whole tree, sandbox, scripts traced) ─► 6 normalize ─► 8a rules (whole project)   [as before]
//   for every installed package:
//     2 metadata (its package.json)                                   no execution, all packages
//     3 claims   (its files, LLM or static; policy below)             no execution, host-side reads
//   for every DIRECT dependency (what the developer's code will require):
//     4 exercise (template program, plus an LLM-written one)          sandbox, traced, judged by the same rules
//   for every installed package:
//     7 compare  (its claims vs ITS install scripts + ITS exercise runs)
//     8b Jev     (all of the above, with the rules as the floor)
//   ─► combineOutcome(): PASS / BLOCKED / REVIEW / FAILED, with the stage that decided it
//
// Why per package and not per project: claims, metadata and Jev are about ONE package's story and behavior.
// The install trace already says which package's script did what (origin 'lifecycle:<pkg>:<event>'), so each
// package is compared only with its own scripts. 'lifecycle:unknown' belongs to nobody we can name; it stays
// in the whole-project rules verdict, which is judged and printed exactly as before (fail loud).
//
// Claims policy (cost and latency control, see docs/design-taster-check.md):
//   default   LLM claims for direct dependencies and for every package whose install script ran; static
//             claims (deterministic, free) for the rest. Those are the packages whose story we test hardest:
//             the ones the developer calls, and the ones that ran code on install.
//   --deep    LLM claims for every installed package.
//   --no-llm  static everywhere (and template-only exercise programs). Also when there is no API key.
//
// Everything an LLM does here goes through src/llm/claude.js (no tools, schema-checked JSON, the shared spend
// ledger and cap). LLM output is the package's own story or a test program, never a verdict.
import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, relative } from 'node:path';
import { installPackage } from '../install/install.js';
import { normalizeTrace } from '../trace/normalize.js';
import { judge } from '../verdict/verdict.js';
import { checkMetadata } from '../metadata/metadata.js';
import { extractClaims } from '../claims/claims.js';
import { lifecycleOf } from '../claims/static.js';
import { exercisePackage, judgeExercise } from '../exercise/exercise.js';
import { generateLlmProgram, llmWanted, toTestProgram } from '../exercise/llm-generator.js';
import { buildTemplateProgram } from '../exercise/template.js';
import { compareClaims } from '../compare/compare.js';
import { jevJudge } from '../jev/jev.js';
import { spentUsd } from '../llm/claude.js';

const VERDICT_RANK = { SAFE: 0, SUSPICIOUS: 1, MALICIOUS: 2 };
const OUTCOME_RANK = { PASS: 0, REVIEW: 1, FAILED: 2, BLOCKED: 3 };
const SEVERITY_RANK = { HIGH: 0, MEDIUM: 1, LOW: 2, INFO: 3 };
const DEFAULT_CONCURRENCY = 4;

// ---- the outcome: how the stages combine (pure; unit-tested in test/pipeline.test.js) ------------------------
/**
 * Decide the project's outcome from every stage's result. Each reason names the stage that raised it, so the
 * report can say which stage caught what.
 *
 * Order of precedence, highest first (same as the install-only outcome() in src/cli/taster.js, extended):
 *   BLOCKED  the rules judge called something MALICIOUS: the whole-project install verdict, or any exercise
 *            run. Or Jev decided BLOCK. Wins even over a failed install or exercise: malware often breaks the
 *            run it rides on. (With today's placeholder weights Jev can only BLOCK what the rules already
 *            call MALICIOUS; see thresholds.js.)
 *   FAILED   the check did not complete: the install failed, nothing was traced, there is no rules verdict,
 *            a direct dependency's exercise run produced no evidence or was killed by the sandbox timeout,
 *            or the claims or Jev stage threw for a
 *            package. No evidence is not evidence of
 *            safety, so a broken check is never PASS (and never only REVIEW).
 *   REVIEW   something a person should read first: a SUSPICIOUS rules verdict (install, or the load run), a HIGH
 *            comparison finding (a claim the package broke, an injection attempt), a HIGH metadata finding,
 *            or a Jev MANUAL_REVIEW.
 *   PASS     none of the above.
 * The exercise has a load run (require() only: judged like an install script) and API runs (exports called
 * with made-up arguments: only MALICIOUS decides; see decisiveRules() for why MEDIUM there does not).
 * The explainable rules are the floor: nothing in a later stage can lower a rules MALICIOUS or SUSPICIOUS.
 * Compare, metadata and Jev can only ADD reasons. MEDIUM/LOW compare and metadata findings are reported but do
 * not change the outcome by themselves; they reach it through Jev (its features) or not at all.
 *
 * @param {{ installError?: string, traced: boolean, projectVerdict: import('../verdict/types.js').Verdict|null,
 *           packages: Array<{ name: string, version: string, direct?: boolean,
 *             exercise?: { skipped?: string|null, runs: Array<{ kind: 'load'|'api', generator: string, env?: Record<string,string>|null, timedOut?: boolean, verdict: import('../verdict/types.js').Verdict|null, error?: string|null }> }|null,
 *             comparison?: import('../compare/types.js').Comparison|null,
 *             metadata?: import('../metadata/types.js').MetadataReport|null,
 *             jev?: import('../jev/types.js').JevResult|null, stageErrors?: Array<{ stage: string, error: string }> }> }} input
 * @returns {{ outcome: 'PASS'|'BLOCKED'|'REVIEW'|'FAILED', reasons: Array<{ outcome: string, stage: string, package: string|null, why: string }> }}
 */
export function combineOutcome({ installError, traced, projectVerdict, packages = [] }) {
  const reasons = [];
  const add = (outcome, stage, pkg, why) => reasons.push({ outcome, stage, package: pkg, why });
  const id = (p) => `${p.name}@${p.version}`;
  const rulesOf = (v) => [...new Set((v?.findings ?? []).map((f) => f.rule))].join(', ');

  // Whose scripts: 'lifecycle:<pkg>:<event>' names the package; anything else (lifecycle:unknown) is shown as is.
  const blamed = (v) => [...new Set((v?.findings ?? []).flatMap((f) => String(f.origin).split(', ')).map((o) => /^lifecycle:(.+):[^:]+$/.exec(o)?.[1] ?? o))].join(', ');
  if (projectVerdict?.verdict === 'MALICIOUS') add('BLOCKED', 'install', blamed(projectVerdict), `install scripts judged MALICIOUS by the rules (${rulesOf(projectVerdict)})`);
  if (projectVerdict?.verdict === 'SUSPICIOUS') add('REVIEW', 'install', blamed(projectVerdict), `install scripts judged SUSPICIOUS by the rules (${rulesOf(projectVerdict)})`);
  if (installError) add('FAILED', 'install', null, `install failed: ${installError}`);
  else if (!traced) add('FAILED', 'install', null, 'the install was not traced');
  else if (!projectVerdict) add('FAILED', 'install', null, 'no rules verdict for the install');

  for (const p of packages) {
    const ex = p.exercise;
    if (ex && !ex.skipped) {
      for (const r of ex.runs ?? []) {
        const run = `${r.kind === 'load' ? 'load run (require)' : `${r.generator} API program`}${envLabel(r.env)}`;
        if (r.verdict?.verdict === 'MALICIOUS') add('BLOCKED', 'exercise', id(p), `${run} judged MALICIOUS by the rules (${rulesOf(r.verdict)})`);
        else if (r.verdict?.verdict === 'SUSPICIOUS' && r.kind === 'load') add('REVIEW', 'exercise', id(p), `${run} judged SUSPICIOUS by the rules (${rulesOf(r.verdict)})`);
        else if (!r.verdict) add('FAILED', 'exercise', id(p), `${run} produced no evidence${r.error ? `: ${r.error}` : ''}`);
        // Killed by the sandbox timeout: the program's own deadline is a timer, so only a blocked event loop (a
        // busy wait on require(), say) gets here, and whatever the package does after the wait was never seen.
        else if (r.timedOut) add('FAILED', 'exercise', id(p), `${run} timed out (the package kept the program from finishing), so what it does after that was not observed`);
      }
      if (!(ex.runs ?? []).length) add('FAILED', 'exercise', id(p), 'no exercise run happened');
    }
    // Compare and Jev can only ADD reasons, so a stage that crashed would otherwise leave a clean PASS (e.g. Jev
    // refusing weights.json after a feature change without retraining: every package, silently).
    for (const e of p.stageErrors ?? []) add('FAILED', e.stage, id(p), `the ${e.stage} stage failed: ${e.error}`);
    const cmpHigh = [...new Set((p.comparison?.findings ?? []).filter((f) => f.severity === 'HIGH').map((f) => f.rule))];
    if (cmpHigh.length) add('REVIEW', 'compare', id(p), `claims vs behavior: ${cmpHigh.join(', ')}`);
    const metaHigh = [...new Set((p.metadata?.findings ?? []).filter((f) => f.severity === 'HIGH').map((f) => f.rule))];
    if (metaHigh.length) add('REVIEW', 'metadata', id(p), `manifest: ${metaHigh.join(', ')}`);
    if (p.jev?.decision === 'BLOCK') add('BLOCKED', 'jev', id(p), `Jev BLOCK (p=${p.jev.pMalicious.toFixed(3)})`);
    else if (p.jev?.decision === 'MANUAL_REVIEW') add('REVIEW', 'jev', id(p), `Jev MANUAL_REVIEW (p=${p.jev.pMalicious.toFixed(3)})`);
  }

  const outcome = reasons.reduce((o, r) => (OUTCOME_RANK[r.outcome] > OUTCOME_RANK[o] ? r.outcome : o), 'PASS');
  reasons.sort((a, b) => OUTCOME_RANK[b.outcome] - OUTCOME_RANK[a.outcome]);
  return { outcome, reasons };
}

// ---- small pure helpers -------------------------------------------------------------------------------------
/**
 * The worse of several rules verdicts, as one Verdict (same contract): the worst label, every finding
 * (highest severity first), the notes of each. Used for "what the rules say about this package" across its
 * install scripts and its exercise runs.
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

/** The same Evidence, keeping only entries whose origin passes `keep`. Stats stay (they describe the trace). */
export function filterEvidence(ev, keep) {
  if (!ev) return null;
  return { ...ev, processes: ev.processes.filter((x) => keep(x.origin)), files: ev.files.filter((x) => keep(x.origin)),
    network: ev.network.filter((x) => keep(x.origin)), dns: ev.dns.filter((x) => keep(x.origin)) };
}

/**
 * The load-only exercise program: the template with a call budget of zero, so it loads the package
 * (require, then import) and waits the settle period, and calls nothing. Same guards, same deadline.
 * @returns {import('../exercise/types.js').TestProgram}
 */
export function loadOnlyProgram(name) {
  return { generator: 'template', model: null, source: buildTemplateProgram(name, { maxCalls: 0 }),
    notes: ['load only: require() (import() as fallback), settle, no calls'] };
}

/**
 * The rules verdicts that DECIDE for one package: its install scripts, its load run, and any API run the
 * rules call MALICIOUS. An API run's MEDIUM/LOW findings are left out of this (they stay in the report, in
 * compare and in Jev's features): we called its exports with made-up arguments, and opening a server,
 * connecting somewhere or starting a helper binary is what many APIs are for (esbuild.serve() listens on
 * 0.0.0.0:8000; measured). Credential access, persistence and exfiltration are never an API's job, so HIGH
 * still decides.
 */
export function decisiveRules({ install, runs = [] }) {
  return mergeVerdicts([install, ...runs.filter((r) => r.kind === 'load' || r.verdict?.verdict === 'MALICIOUS').map((r) => r.verdict)]);
}

/**
 * Origins of one package's own install scripts. Names cannot contain ':', so the prefix is exact.
 * Takes several names because npm labels a script with the MANIFEST name (npm_package_name), which differs
 * from the directory name for an alias (`"dep": "file:x.tgz"` or `npm:other@1`). Found by the live test:
 * matching the directory name only made an aliased package's own postinstall invisible to its per-package
 * rules (the whole-project verdict still saw it).
 * @param {string|string[]} names
 */
export const ownScripts = (names) => {
  const prefixes = [names].flat().map((n) => `lifecycle:${n}:`);
  return (origin) => typeof origin === 'string' && prefixes.some((x) => origin.startsWith(x));
};

/** The names a package's scripts can carry in the trace: its install name and its manifest name. */
export const scriptNamesOf = (p) => [...new Set([p.name, typeof p.manifest?.name === 'string' ? p.manifest.name : null].filter(Boolean))];

/**
 * Which packages get LLM claims (see the policy at the top of this file).
 * @returns {boolean}
 */
export function wantsLlmClaims({ direct, scriptRan }, { llm = true, deep = false } = {}) {
  if (!llm) return false;
  return deep || direct || scriptRan;
}

/** Run `fn` over `items` with at most `n` in flight. Results keep the input order. */
export async function pool(items, n, fn) {
  const out = new Array(items.length);
  let next = 0;
  const worker = async () => { while (next < items.length) { const i = next++; out[i] = await fn(items[i], i); } };
  await Promise.all(Array.from({ length: Math.min(n, items.length) }, worker));
  return out;
}

/**
 * Every package directory under node_modules, scoped and nested, with its parsed manifest. Identical
 * name@version copies (npm nests a second copy when hoisting conflicts) are one entry with several paths.
 * The manifest is attacker-written; it is only parsed here, and the name used is the one npm installed it
 * under (the directory), which is what require() resolves.
 * A directory with no readable manifest is still a package: npm never installs one like that, but an install
 * script can delete or garble its own package.json afterwards, and require('<dir>') then still loads index.js.
 * Skipping it made the package (and everything nested under it) vanish from stages 2-8b, so a require()-time
 * payload behind a deleted manifest was a PASS. It is listed with manifest {} and manifestError set.
 */
export function listPackages(installDir) {
  const byId = new Map();
  const visit = (dir, depth, scope = '') => {
    let entries;
    try { entries = readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      if (!e.isDirectory() || e.name.startsWith('.')) continue;
      if (e.name.startsWith('@')) { if (!scope) visit(join(dir, e.name), depth, `${e.name}/`); continue; }
      const pkgDir = join(dir, e.name);
      let manifest = null;
      try { manifest = JSON.parse(readFileSync(join(pkgDir, 'package.json'), 'utf8')); } catch { /* below */ }
      const manifestError = !manifest || typeof manifest !== 'object' || Array.isArray(manifest) ? 'package.json is missing or unreadable after the install' : null;
      if (manifestError) manifest = {};
      const name = `${scope}${e.name}`;
      const version = typeof manifest.version === 'string' ? manifest.version : '0.0.0';
      const key = `${name}@${version}`;
      const rel = relative(installDir, pkgDir);
      if (byId.has(key)) byId.get(key).paths.push(rel);
      else byId.set(key, { name, version, dir: pkgDir, paths: [rel], topLevel: depth === 0, manifest, manifestError });
      visit(join(pkgDir, 'node_modules'), depth + 1);
    }
  };
  visit(join(installDir, 'node_modules'), 0);
  return [...byId.values()].sort((a, b) => a.name.localeCompare(b.name) || a.version.localeCompare(b.version));
}

/** Direct dependencies of the project, by group. Hostile names are fine here: they are only compared. */
export function directDependencies(manifest) {
  const out = new Map();
  for (const group of ['dependencies', 'optionalDependencies', 'devDependencies']) {
    const deps = manifest?.[group];
    if (!deps || typeof deps !== 'object') continue;
    for (const name of Object.keys(deps)) if (!out.has(name)) out.set(name, group);
  }
  return out;
}

/** ' with NODE_ENV=production' for a run with extra environment (--env-variants), '' otherwise. */
export const envLabel = (env) => (env && Object.keys(env).length ? ` with ${Object.entries(env).map(([k, v]) => `${k}=${v}`).join(' ')}` : '');

// --env-variants: extra load runs, each with one environment a real deployment has and a one-shot analysis
// run usually does not (red-team #16: a payload that fires only when NODE_ENV=production).
const ENV_VARIANTS = [{ NODE_ENV: 'production' }];

const elapsed = (t0) => Date.now() - t0;
const msg = (e) => (e instanceof Error ? e.message : String(e));

// ---- the pipeline -------------------------------------------------------------------------------------------
/**
 * Check a project: install its tree in the sandbox and run every stage over what was installed.
 *
 * @param {string} dir   the project directory (package.json, ideally package-lock.json)
 * @param {Object} [opts]
 * @param {boolean} [opts.llm]        false = --no-llm: static claims and template programs only
 * @param {boolean} [opts.fast]       skip stage 4 (install-time check only, as before)
 * @param {boolean} [opts.deep]       LLM claims for every installed package, not only direct + scripted ones
 * @param {boolean} [opts.envVariants] one more load run per direct dependency for each ENV_VARIANTS entry
 *                                     (NODE_ENV=production); off by default, it costs one sandbox run (~1-2 s) each
 * @param {number}  [opts.concurrency] parallel LLM calls (default 4)
 * @param {any}     [opts.client]     injected fake Claude client (tests); nothing is spent or logged then
 * @param {(line: string) => void} [opts.progress]  called with one line per stage as it starts
 * @returns {Promise<Object>}  the pipeline report (see docs/design-taster-check.md, "The pipeline")
 */
export async function checkProject(dir, opts = {}) {
  const { fast = false, deep = false, envVariants = false, concurrency = DEFAULT_CONCURRENCY, client } = opts;
  const llm = opts.llm !== false && llmWanted({ llm: opts.llm, client }).use;
  const progress = opts.progress ?? (() => {});
  const t0 = Date.now();
  const timings = {};
  const notes = [];
  const llmCalls = [];
  const ledgerBefore = client ? 0 : spentUsd();
  if (opts.llm !== false && !llm) notes.push(`LLM stages off: ${llmWanted({ client }).why}; static claims and template programs only`);

  // ---- stage 1 install, 6 normalize, 8a rules: exactly the install-only check -------------------------------
  progress('stage 1  installing the whole tree in the sandbox (offline, install scripts traced)');
  let t = Date.now();
  const install = await installPackage({ source: { kind: 'project', dir } }); // throws if the project cannot be prepared
  const workDir = dirname(install.installDir);
  let installEvidence = null, projectVerdict = null;
  if (install.trace) {
    installEvidence = normalizeTrace(readFileSync(install.trace, 'utf8'), {
      lifecycle: install.lifecycle, traceScope: 'scripts', scriptsRun: install.scriptsRun, workDir,
      installDir: install.installDir, nodePrefix: dirname(dirname(process.execPath)), source: 'install',
    });
    // With the install result, judge() also checks the trace's integrity (RT-7, src/trace/integrity.js): a
    // script npm announced whose log is gone (TRACE_MISSING) or a log with a NUL hole (TRACE_TAMPERED) is HIGH.
    // Without it, a postinstall that deleted its own log looked like "no install scripts ran" (findings-redteam #18).
    projectVerdict = judge(installEvidence, { installResult: install });
    writeFileSync(join(workDir, 'evidence.json'), JSON.stringify(installEvidence, null, 2));
    writeFileSync(join(workDir, 'verdict.json'), JSON.stringify(projectVerdict, null, 2));
  }
  timings.install = elapsed(t);

  const base = { project: install.package, workDir, install, installEvidence, projectVerdict, notes, llmCalls, timings };
  if (install.error || !installEvidence) {
    // Nothing more can be judged honestly on a tree that did not install. The rules verdict (if any) still
    // counts: a MALICIOUS script that broke the install is BLOCKED.
    const { outcome, reasons } = combineOutcome({ installError: install.error, traced: Boolean(install.trace), projectVerdict, packages: [] });
    notes.push('stages 2-8b were not run: the install did not complete');
    timings.total = elapsed(t0);
    return finish({ ...base, packages: [], outcome, reasons, ledgerBefore, client });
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

  // ---- stage 2 metadata: every package, no execution ----------------------------------------------------
  progress(`stage 2  metadata checks on ${pkgs.length} packages`);
  t = Date.now();
  for (const p of pkgs) p.metadata = checkMetadata(p.manifest, { hasBindingGyp: existsSync(join(p.dir, 'binding.gyp')) });
  timings.metadata = elapsed(t);

  // ---- stage 3 claims and stage 4 exercise run side by side ------------------------------------------------
  // Claims are host-side reads plus model calls; the exercise runs are sandbox runs. They do not depend on
  // each other, so they overlap. Their timings are each stage's own wall time (they add up to more than total).
  const llmClaimsFor = pkgs.filter((p) => wantsLlmClaims({ direct: p.direct, scriptRan: p.scriptsRan.length > 0 }, { llm, deep }));
  progress(`stage 3  claims for ${pkgs.length} packages (${llmClaimsFor.length} by LLM, ${pkgs.length - llmClaimsFor.length} static)`);
  const claimsStage = (async () => {
    const t3 = Date.now();
    await pool(pkgs, concurrency, async (p) => {
      const useLlm = llmClaimsFor.includes(p);
      try {
        p.claims = await extractClaims(p.dir, { llm: useLlm, client, withUsage: true });
      } catch (e) {
        // extractClaims falls back to static on model trouble; a throw here is a bug, kept visible.
        p.claims = null;
        p.stageErrors.push({ stage: 'claims', error: msg(e) });
        notes.push(`claims for ${p.name}@${p.version} failed: ${msg(e)}`);
      }
      if (p.claims?._llm) llmCalls.push({ stage: 'claims', package: `${p.name}@${p.version}`, model: p.claims.model, usd: p.claims._llm.usd, ms: p.claims._llm.ms });
    });
    timings.claims = elapsed(t3);
  })();

  const toExercise = fast ? [] : pkgs.filter((p) => p.direct);
  if (fast) notes.push('--fast: stage 4 skipped, so behavior on require() was NOT checked');
  const exerciseStage = (async () => {
    const t4 = Date.now();
    if (!toExercise.length) { timings.exercise = 0; return; }
    progress(`stage 4  exercising ${toExercise.length} direct dependencies (load${envVariants ? ', load with NODE_ENV=production' : ''}, template${llm ? ', LLM-written' : ''} programs; sandboxed, traced)`);
    // An InstallResult for "this dependency, inside the project's install": same scratch directory and
    // node_modules (so require() resolves exactly as in the project), the dependency's own name and manifest.
    const irFor = (p) => ({ ...install, package: { name: p.name, version: p.version, sha256: '' }, manifest: p.manifest, lifecycle: lifecycleOf(p.manifest) });
    // Model-written programs are generated in parallel first (host-side, no package code runs); the sandbox
    // runs are sequential because they share one scratch directory and its run numbering.
    const llmPrograms = llm
      ? await pool(toExercise, concurrency, async (p) => {
        try {
          const out = await generateLlmProgram(irFor(p), { client });
          llmCalls.push({ stage: 'exercise', package: `${p.name}@${p.version}`, model: out.model, usd: out.usd, ms: out.ms });
          return toTestProgram(out, p.name);
        } catch (e) {
          return { failed: `LLM program not generated, template only: ${msg(e).slice(0, 200)}` };
        }
      })
      : toExercise.map(() => null);
    for (const [i, p] of toExercise.entries()) {
      const runs = [];
      const record = (kind, generator, ex, extraNotes = [], env = null) => { const verdict = judgeExercise(ex); runs.push({
        kind, generator, env, verdict, result: ex, timedOut: ex.run?.timedOut === true,
        // judgeExercise also refuses a trace in which the program never appears; say why, since ex.error is unset then.
        error: ex.error ?? (verdict ? null : 'the trace holds no process of the test program (strace did not attach, or node never started)'),
        notes: [...extraNotes, ...(ex.program?.notes ?? [])],
      }); };
      // Run 1, load: require()/import() it and wait. This is what every project that depends on it does, so
      // its findings count exactly like an install script's.
      record('load', 'template', await exercisePackage(irFor(p), { program: loadOnlyProgram(p.name) }));
      // --env-variants: the same load run again with NODE_ENV=production (and any other variant). A load run,
      // so it decides like one. Same install, same scratch HOME, as a real second start of the app would be.
      if (envVariants) {
        for (const env of ENV_VARIANTS) record('load', 'template', await exercisePackage(irFor(p), { program: loadOnlyProgram(p.name), env }), [], env);
      }
      // Run 2, api (template): call every export with boring arguments. Run 3, api (llm): the model's program,
      // which reads the README and can reach token-gated paths the template cannot (docs/design-exercise.md).
      record('api', 'template', await exercisePackage(irFor(p), { llm: false }));
      const prog = llmPrograms[i];
      const exNotes = [];
      if (prog?.failed) exNotes.push(prog.failed);
      else if (prog && prog.generator !== 'llm') exNotes.push(...prog.notes); // rejected by the filter: the template already ran
      else if (prog) record('api', 'llm', await exercisePackage(irFor(p), { program: prog }));
      p.exercise = { skipped: null, runs, verdict: mergeVerdicts(runs.map((r) => r.verdict)), notes: exNotes };
    }
    timings.exercise = elapsed(t4);
  })();
  await Promise.all([claimsStage, exerciseStage]);
  for (const p of pkgs) if (!p.exercise) p.exercise = { skipped: fast ? '--fast' : p.direct ? 'not run' : 'not a direct dependency', runs: [], verdict: null, notes: [] };

  // ---- stage 7 compare and 8b Jev, per package --------------------------------------------------------------
  progress('stage 7  comparing each package\'s claims with what it did; stage 8b Jev');
  t = Date.now();
  for (const p of pkgs) {
    p.installEvidence = filterEvidence(installEvidence, ownScripts(p.scriptNames));
    const exEvidence = p.exercise.runs.map((r) => r.result.evidence).filter(Boolean);
    p.comparison = compareClaims(p.claims, [p.installEvidence, ...exEvidence], { package: { name: p.name, version: p.version } });
  }
  timings.compare = elapsed(t);
  t = Date.now();
  for (const p of pkgs) {
    // Integrity findings that name this package's own script (TRACE_MISSING) belong to it too, so its row,
    // its details and Jev's rules floor show them; TRACE_TAMPERED names no package and stays project-wide.
    const ownIntegrity = (projectVerdict?.findings ?? []).filter((f) => /^TRACE_/.test(f.rule) && ownScripts(p.scriptNames)(f.origin));
    p.rules = { install: mergeVerdicts([judge(p.installEvidence), ownIntegrity.length ? { verdict: 'MALICIOUS', findings: ownIntegrity, notes: [] } : null]), exercise: p.exercise.verdict };
    // The rules baseline Jev wraps: what the explainable rules DECIDE about this package (install scripts, the
    // load run, a MALICIOUS API run), so "Jev agrees with the rules" means with the same floor the outcome uses.
    p.rules.decisive = decisiveRules({ install: p.rules.install, runs: p.exercise.runs });
    // Jev reads one exercise trace: the worst run's. Ties go to the template API run, which saw the most.
    const rank = (r) => VERDICT_RANK[r.verdict?.verdict ?? 'SAFE'] * 10 + (r.kind === 'api' && r.generator === 'template' ? 1 : 0);
    const worstRun = p.exercise.runs.reduce((w, r) => (!w || rank(r) > rank(w) ? r : w), null);
    try {
      p.jev = jevJudge({
        installEvidence: p.installEvidence, exerciseEvidence: worstRun?.result.evidence ?? undefined,
        metadata: p.metadata, claims: p.claims ?? undefined, comparison: p.comparison, rulesVerdict: p.rules.decisive,
      });
    } catch (e) {
      p.jev = null;
      p.stageErrors.push({ stage: 'jev', error: msg(e) });
      notes.push(`Jev failed for ${p.name}@${p.version}: ${msg(e)}`);
    }
  }
  timings.jev = elapsed(t);

  const { outcome, reasons } = combineOutcome({ installError: install.error, traced: true, projectVerdict, packages: pkgs });
  timings.total = elapsed(t0);
  return finish({ ...base, packages: pkgs, outcome, reasons, ledgerBefore, client });
}

/** Shape the report: plain JSON, big traces left on disk with their paths. */
function finish({ project, workDir, install, installEvidence, projectVerdict, packages, outcome, reasons, notes, llmCalls, timings, ledgerBefore, client }) {
  const usd = llmCalls.reduce((s, c) => s + (c.usd ?? 0), 0);
  const ledgerUsd = client ? 0 : Math.max(0, spentUsd() - ledgerBefore);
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
      metadata: p.metadata,
      claims: p.claims,
      exercise: {
        skipped: p.exercise.skipped, verdict: p.exercise.verdict, notes: p.exercise.notes,
        runs: p.exercise.runs.map((r) => ({
          kind: r.kind, generator: r.generator, env: r.env, model: r.result.program.model, verdict: r.verdict, error: r.error, notes: r.notes,
          run: r.result.run, trace: r.result.trace, program: r.result.program.source, stdoutTail: r.result.output.stdout.slice(-2000),
        })),
      },
      rules: p.rules,
      stageErrors: p.stageErrors,
      comparison: p.comparison,
      jev: p.jev,
    })),
    timings,
    llm: { calls: llmCalls, usd, ledgerUsd },
    notes,
  };
  try { writeFileSync(join(workDir, 'report.json'), JSON.stringify(report, null, 2)); } catch { /* best effort */ }
  return report;
}
