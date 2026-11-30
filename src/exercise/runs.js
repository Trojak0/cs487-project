// Stage 4 for the pipeline: the runs of ONE package, returned as a list of per-run records.
//
//   load   require() it and wait; call nothing (the template with a call budget of zero). This is what every
//          project that depends on the package does, so the pipeline judges it like an install script.
//   load + env variant, one per entry of opts.envVariants (e.g. NODE_ENV=production): the same load run with
//          an environment a real deployment has and a one-shot analysis does not (red-team #16).
//   api    template: call every export with boring arguments.
//   api    model: the program the model wrote after reading the README (opt-in, filtered; see exercise-all.js).
//
// Why a list and not one merged verdict (what exerciseAll() gives): the pipeline decides PER RUN. A load run
// that is SUSPICIOUS asks for review; an API run only decides when it is MALICIOUS, because many honest APIs
// open a server or connect somewhere when called (design decision, docs/design-taster-check.md). A "worst of
// all runs" verdict cannot express that, and would hide which run said what. exerciseAll() and
// combineExercise() stay as they are for the live exercise script.
//
// Order and short-circuits, and why:
//   1. Load run first. No evidence from it -> stop: the run did not work, so more runs add nothing, and the
//      model is not paid for. (The caller reports FAILED from the record.)
//   2. Variants, then the template API run. A MALICIOUS load run does not stop the template API run: it is a
//      free sandbox run and its evidence is what compare reads.
//   3. The model run only if asked (llm: true), and not when an earlier run is already MALICIOUS: the verdict
//      cannot get worse, and a batch over malware samples should not pay for a model call that changes
//      nothing (alwaysRunModel overrides, for the live script). A program the filter rejects or a model that
//      fails gives a note and NO second template run: a failed generation never makes a duplicate run.
import { buildTemplateProgram } from './template.js';
import { exerciseOutcome, exercisePackage, judgeExercise } from './exercise.js';
import { generateProgramWithRaw } from './llm-generator.js';

/** @typedef {import('./types.js').ExerciseResult} ExerciseResult */
/** @typedef {import('./types.js').RunRecord} RunRecord */

/**
 * The load-only program: the template with a call budget of zero. Same guards, same deadline.
 * @param {string} name
 * @returns {import('./types.js').TestProgram}
 */
export function loadOnlyProgram(name) {
  return { generator: 'template', model: null, source: buildTemplateProgram(name, { maxCalls: 0 }),
    notes: ['load only: require() (import() as fallback), settle, no calls'] };
}

/**
 * @param {import('../install/types.js').InstallResult} installResult  its scratch directory is reused
 * @param {Object} [opts]   everything exercisePackage() takes (timeoutMs, seccompBpf, trace, sandbox), plus:
 * @param {Array<Record<string,string>>} [opts.envVariants]  one extra load run per entry
 * @param {boolean} [opts.llm]            run a model-written program too. Default false.
 * @param {boolean} [opts.alwaysRunModel] run it even when an earlier run is already MALICIOUS
 * @param {(run: RunRecord) => void} [opts.onRun]  called as each run finishes (live progress); its errors are ignored
 * @param {any} [opts.client] @param {string} [opts.model] @param {string} [opts.ledger] @param {() => boolean} [opts.available]
 * @returns {Promise<{ runs: RunRecord[], modelReply: object|null, notes: string[] }>}
 *   notes say why runs that could have happened did not (never silently).
 */
export async function exerciseRuns(installResult, opts = {}) {
  const { llm, alwaysRunModel, envVariants = [], client, model, ledger, available, onRun, ...runOpts } = opts;
  delete runOpts.program; // this function decides which program runs
  delete runOpts.env;     // and which environment each run gets
  const name = installResult.package.name;
  const runs = [];
  const notes = [];

  /** Run one program, judge it at once (the verdict is fixed before the next run touches the scratch tree). */
  const record = async (kind, program, env = null) => {
    const result = await exercisePackage(installResult, { ...runOpts, program, ...(env ? { env } : {}) });
    const verdict = judgeExercise(result);
    const outcome = exerciseOutcome(result);
    const run = { kind, generator: program.generator, env, verdict, outcome, result,
      timedOut: result.run.timedOut === true,
      // judgeExercise gives null when nothing usable was recorded; say why, since result.error may be unset.
      error: result.error ?? (verdict ? (outcome.ok ? null : outcome.reason) : outcome.reason),
      notes: program.notes ?? [] };
    runs.push(run);
    // A display hook (live -v lines). Whatever it does, it must not change a security result.
    try { onRun?.(run); } catch { /* ignored on purpose */ }
    return run;
  };

  const load = await record('load', loadOnlyProgram(name));
  if (load.verdict === null) {
    notes.push('the load run left no evidence, so no further run was made');
    return { runs, modelReply: null, notes };
  }
  for (const env of envVariants) await record('load', loadOnlyProgram(name), env);
  await record('api', { generator: 'template', model: null, source: buildTemplateProgram(name), notes: [] });

  if (llm !== true) { notes.push('model run not requested (LLM stages are off)'); return { runs, modelReply: null, notes }; }
  if (!alwaysRunModel && runs.some((r) => r.verdict?.verdict === 'MALICIOUS')) {
    notes.push('model run skipped: an earlier run is already MALICIOUS');
    return { runs, modelReply: null, notes };
  }
  const { program, reply } = await generateProgramWithRaw(installResult, { llm: true, client, model, ledger, available });
  if (program.generator !== 'llm') { notes.push(`model program not used: ${program.notes.join('; ')}`); return { runs, modelReply: reply, notes }; }
  await record('api', program);
  return { runs, modelReply: reply, notes };
}
