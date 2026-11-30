// Stage 4c: combine the verdict of the template run with the verdict of the model-program run.
//
// Why two runs and not one: the template calls every export with blind arguments and is always the same, so a
// package cannot hide from it by being "skipped"; the model's program uses the package the way its README
// says, which reaches behavior gated on realistic input. Each run is judged on its own (judgeExercise) and
// this file merges the two verdicts. It works on Verdict objects only, so it adds nothing to the contract.
//
// Rule: the worse verdict wins (design decision, docs/design-exercise.md). A finding only the model's run saw
// is kept and CONVICTS like any other, but is named in the notes, because the model's program shares a
// process with the package and could in principle be the cause. The filter, the wrapper and the printed
// program source in the report are how a reader checks that.
import { printable } from '../metadata/metadata.js';

/** @typedef {import('../verdict/types.js').Verdict} Verdict */

const RANK = { SAFE: 0, UNKNOWN: 1, SUSPICIOUS: 2, MALICIOUS: 3 };
const SEVERITY = { HIGH: 0, MEDIUM: 1, LOW: 2 };
const keyOf = (f) => `${f.rule}\u0000${f.origin}\u0000${f.summary}`;

/**
 * @param {Verdict|null} templateVerdict   judgeExercise() of the template run; null = that run left no evidence
 * @param {Verdict|null} [modelVerdict]    judgeExercise() of the model run; undefined = there was no model run,
 *                                         null = there was one and it left no evidence
 * @returns {Verdict|null}  null only when the template run left no evidence (the caller reports FAILED)
 */
export function combineExercise(templateVerdict, modelVerdict) {
  if (!templateVerdict) return null;
  if (modelVerdict === undefined) return templateVerdict;

  if (modelVerdict === null) {
    // A run that produced nothing is not a clean run: SAFE becomes UNKNOWN, anything worse stays as it was.
    return {
      verdict: templateVerdict.verdict === 'SAFE' ? 'UNKNOWN' : templateVerdict.verdict,
      findings: [...templateVerdict.findings],
      notes: [...new Set(templateVerdict.notes.map((n) => `template run: ${n}`)), 'model-program run produced no evidence, so it cannot count as clean'],
    };
  }

  const seen = new Set(templateVerdict.findings.map(keyOf));
  const modelOnly = modelVerdict.findings.filter((f) => !seen.has(keyOf(f)));
  const findings = [...templateVerdict.findings, ...modelOnly]
    .map((f, i) => ({ f, i }))
    .sort((a, b) => (SEVERITY[a.f.severity] ?? 3) - (SEVERITY[b.f.severity] ?? 3) || a.i - b.i)
    .map(({ f }) => f);
  const notes = [
    ...new Set(templateVerdict.notes.map((n) => `template run: ${n}`)),
    ...new Set(modelVerdict.notes.map((n) => `model run: ${n}`)),
  ];
  for (const f of modelOnly) {
    // The origin carries the package name, which is attacker text: escape it.
    notes.push(`model-program run only: ${printable(f.rule, 60)} (${printable(f.origin, 120)}); the program itself is a possible cause, read its source before trusting this`);
  }
  const worse = RANK[modelVerdict.verdict] > RANK[templateVerdict.verdict] ? modelVerdict.verdict : templateVerdict.verdict;
  return { verdict: worse, findings, notes };
}
