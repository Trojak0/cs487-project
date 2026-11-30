// Stage 4 (Test program + exercise run): write a small program that USES the package (require it, call its
// exports), run it traced inside the sandbox, and normalize that trace into Evidence with source 'exercise'.
// This is what catches packages that do nothing at install time and attack on require() (13 of 30 drawn
// malicious samples). Produced by exercisePackage() in src/exercise/exercise.js.

/**
 * @typedef {Object} TestProgram
 * @property {'template'|'llm'} generator   template = deterministic (offline); llm = Claude-written, then checked
 * @property {string|null} model
 * @property {string} source                the JavaScript that was run (kept for the report)
 * @property {string[]} notes
 */

/**
 * @typedef {Object} ExerciseResult
 * @property {{ name: string, version: string }} package
 * @property {TestProgram} program
 * @property {{ exitCode: number, durationMs: number, timedOut: boolean }} run
 * @property {{ stdout: string, stderr: string }} output   truncated
 * @property {string|null} trace          raw strace log path
 * @property {import('../trace/types.js').Evidence|null} evidence   source === 'exercise'; every origin is 'exercise:<package>' (see docs/design-exercise.md)
 * @property {string} [error]
 */

export const EXERCISE_SHAPE = {
  top: ['package', 'program', 'run', 'output', 'trace', 'evidence'],
  program: ['generator', 'model', 'source', 'notes'],
};

/**
 * One sandbox run of one package, as exerciseRuns() (src/exercise/runs.js) returns it. The pipeline decides per
 * run: a load run counts like an install script, an API run only when MALICIOUS.
 * @typedef {Object} RunRecord
 * @property {'load'|'api'} kind               load = require() only, call nothing; api = exports called
 * @property {'template'|'llm'} generator      who wrote the program
 * @property {Record<string,string>|null} env  the extra environment of an env-variant load run, else null
 * @property {import('../verdict/types.js').Verdict|null} verdict   judgeExercise(); null = no evidence at all
 * @property {import('../verdict/types.js').InstallOutcome} outcome exerciseOutcome(): did the run finish cleanly?
 * @property {ExerciseResult} result
 * @property {boolean} timedOut                killed by the sandbox timeout
 * @property {string|null} error               why there is no clean verdict, when there is not
 * @property {string[]} notes
 */

export const RUN_SHAPE = {
  top: ['kind', 'generator', 'env', 'verdict', 'outcome', 'result', 'timedOut', 'error', 'notes'],
};
