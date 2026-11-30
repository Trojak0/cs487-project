// The evaluation's unit of data: one row per sample (src/eval/result.js builds it; the runner stores a list of
// them in results.json; the report counts them and Jev's training reads them).
//
// Categories are fixed BEFORE any real result, so the numbers cannot be shaped after the fact:
//   detected      the pipeline said BLOCKED
//   flagged       the pipeline said REVIEW (a person would have looked)
//   missed        the pipeline said PASS on a sample labeled malicious (on a benign one: a correct pass)
//   could-not-run the check did not complete (fetch failed, install failed, a stage threw, unknown outcome).
//                 Never counted as detected and never as missed: it is its own number, with reasons.

/**
 * @typedef {Object} EvalRow
 * @property {string} id                    dataset id, e.g. 'npm:name@1.0.0'
 * @property {string} name
 * @property {string} version
 * @property {'malicious'|'benign'} label
 * @property {string} subtype               e.g. 'malicious_intent', 'compromised_lib', 'popular'
 * @property {boolean|null} declaresInstallScript   from the fetch record; null when unknown. Install-time detection is only possible if true.
 * @property {'BLOCKED'|'REVIEW'|'PASS'|'FAILED'|null} outcome   the pipeline's outcome; null when it produced no report
 * @property {'detected'|'flagged'|'missed'|'could-not-run'} category
 * @property {string|null} decidedBy        stage of the worst reason ('install', 'exercise', 'compare', 'metadata', ...), null for PASS or no report
 * @property {{ install: 'BLOCKED'|'REVIEW'|null, exercise: 'BLOCKED'|'REVIEW'|null, compare: 'BLOCKED'|'REVIEW'|null, metadata: 'BLOCKED'|'REVIEW'|null }} byStage
 *           the worst outcome each stage alone raised (FAILED is not a detection and is left out): the ablation
 * @property {'fetch'|'pipeline'|'run'|null} errorKind   why it could not run: no tarball, the pipeline's own FAILED, or it threw
 * @property {string|null} error            cleaned, bounded text; null unless could-not-run
 * @property {{ outcome: string, stage: string, package: string|null, why: string }[]} reasons   the pipeline's reasons, cleaned
 * @property {null|{ featureVersion: string, features: Record<string, number>, missing: string[], rulesVerdict: string|null,
 *                   result: null|{ decision: string, pMalicious: number|null, advisory: boolean } }} jev
 *           Jev's inputs as the named feature vector (a training row) and what it said (advisory unless trained)
 * @property {number} elapsedMs
 * @property {string|null} reportPath       the saved copy of the pipeline report (runSample writes it under <out>/reports; the pipeline's own copy is scratch and is deleted), null when there is none
 */

export const CATEGORIES = Object.freeze(['detected', 'flagged', 'missed', 'could-not-run']);
export const STAGES = Object.freeze(['install', 'exercise', 'compare', 'metadata']);

export const EVAL_ROW_SHAPE = {
  top: ['id', 'name', 'version', 'label', 'subtype', 'declaresInstallScript', 'outcome', 'category', 'decidedBy', 'byStage', 'errorKind', 'error', 'reasons', 'jev', 'elapsedMs', 'reportPath'],
};
