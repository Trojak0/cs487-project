// Stage 4, the whole exercise stage: the template run, then (only when asked) the model-program run, with the
// two verdicts combined. exercisePackage() stays a single run of one program; this is the sequence around it.
//
// Order, and why:
//   1. Template run, judged IMMEDIATELY. The verdict is fixed before anything else runs, so nothing that
//      happens later (a second run of the same package code) can change it. (A package damaging run 1's
//      files during run 2 fails closed anyway: judgeExercise reads a missing or holed trace as tampering.
//      That later damage is not looked for here; see docs/STATUS.md.)
//   2. No evidence from the template run -> stop, null verdict (the caller reports FAILED). The model is not
//      called: there is nothing to add to a run that did not work.
//   3. Already MALICIOUS -> stop. The verdict cannot get worse, and a batch over hundreds of malware samples
//      should not pay for a model call that cannot change anything (alwaysRunModel overrides, for the live script).
//   4. Generate the model's program (generateProgram never throws; a fallback means NO second run, so a
//      failed generation never produces a duplicate template run), run it in the same scratch tree, judge it.
//   5. combineExercise(): the worse verdict wins.
//
// The model is opt-in (llm: true; an injected client is only the transport): a key sitting in .env must not make a test or a
// demo spend money on its own. TASTER_NO_LLM=1 still wins over llm: true.
import { combineExercise } from './combine.js';
import { exercisePackage, judgeExercise } from './exercise.js';
import { generateProgramWithRaw } from './llm-generator.js';

/** @typedef {import('./types.js').ExerciseResult} ExerciseResult */
/** @typedef {import('../verdict/types.js').Verdict} Verdict */

/**
 * @param {import('../install/types.js').InstallResult} installResult
 * @param {Object} [opts]   everything exercisePackage() takes (timeoutMs, seccompBpf, trace, env, sandbox), plus:
 * @param {boolean} [opts.llm]            run a model-written program too. Default false.
 * @param {boolean} [opts.alwaysRunModel] run it even when the template run is already MALICIOUS
 * @param {any} [opts.client] @param {string} [opts.model] @param {string} [opts.ledger]  for generateProgram (tests inject these)
 * @returns {Promise<{ template: { result: ExerciseResult, verdict: Verdict|null }, model: { result: ExerciseResult, verdict: Verdict|null }|null,
 *                     modelSkipped: string|null, modelReply: object|null, verdict: Verdict|null }>}
 *   verdict is null only when the template run left no evidence. modelSkipped says why there was no model run.
 *   modelReply is what the model wrote (also when the filter rejected it; that text is only ever shown), or null.
 */
export async function exerciseAll(installResult, opts = {}) {
  const { llm, alwaysRunModel, client, model, ledger, available, ...runOpts } = opts;
  delete runOpts.program; // this function decides which program runs

  const templateResult = await exercisePackage(installResult, runOpts);
  const templateVerdict = judgeExercise(templateResult);
  const template = { result: templateResult, verdict: templateVerdict };
  const done = (modelSkipped, modelRun = null, modelReply = null) => ({
    template, model: modelRun, modelSkipped, modelReply,
    verdict: combineExercise(templateVerdict, modelRun ? modelRun.verdict : undefined),
  });

  if (templateVerdict === null) return done('the template run left no evidence');
  if (llm !== true) return done('model run not requested (pass llm: true)');
  if (templateVerdict.verdict === 'MALICIOUS' && !alwaysRunModel) return done('model run skipped: the template run is already MALICIOUS');

  const { program, reply } = await generateProgramWithRaw(installResult, { llm: true, client, model, ledger, available });
  if (program.generator !== 'llm') return done(`model program not used: ${program.notes.join('; ')}`, null, reply);

  const modelResult = await exercisePackage(installResult, { ...runOpts, program });
  return done(null, { result: modelResult, verdict: judgeExercise(modelResult) }, reply);
}
