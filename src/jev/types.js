// Stage 8b (Jev, the "System One" judge): a fast learned model over features from every stage, with a
// calibrated confidence. Low confidence routes to manual review. Produced by jevJudge() in src/jev/jev.js.
//
// It does NOT change the Verdict contract: the rules Verdict stays as is; Jev wraps one.

/**
 * @typedef {Object} JevResult
 * @property {'SAFE'|'MALICIOUS'} label         Jev's call
 * @property {number} pMalicious                calibrated probability, 0..1
 * @property {number} confidence                max(p, 1-p), 0.5..1
 * @property {'ALLOW'|'BLOCK'|'MANUAL_REVIEW'} decision   thresholds in src/jev/thresholds.js
 * @property {boolean} advisory                 true until the weights were trained on real labeled runs: shown everywhere,
 *                                              but the pipeline outcome ignores it (CLAUDE.md principle 7)
 * @property {{ name: string, value: number, weight: number, contribution: number }[]} explanation   top features, signed
 * @property {import('../verdict/types.js').Verdict} rules   the rules baseline Jev was given, carried alongside for comparison
 * @property {{ id: string, trainedOn: string, samples: number }} model   which weights were used and what they were fit on
 * @property {string[]} notes
 */

export const JEV_SHAPE = {
  top: ['label', 'pMalicious', 'confidence', 'decision', 'advisory', 'explanation', 'rules', 'model', 'notes'],
};
