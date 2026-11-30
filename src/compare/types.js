// Stage 7 (Compare): line up what a package CLAIMS (src/claims/types.js) with what it DID (Evidence from the
// install run and the exercise runs). Produced by compareClaims() in src/compare/compare.js.

/**
 * @typedef {Object} BehaviorRef
 * @property {'install'|'exercise'} run
 * @property {'network'|'dns'|'file'|'process'} type
 * @property {string} origin
 * @property {string} summary        e.g. 'connect 192.0.2.1:443/tcp (failed)'
 * @property {Object} entry          the Evidence entry itself
 * @property {'template'|'model'|'both'} [via]   exercise behavior only, and only when the caller said which program ran
 *           (both exercise runs label their evidence 'exercise:<package>', so the origin cannot tell them apart).
 *           'model' = only the model-written program reached it: the token-gated kind of behavior stage 4 exists to find.
 */

/**
 * @typedef {Object} Comparison
 * @property {{ name: string, version: string }} package
 * @property {{ statementId: string, behavior: BehaviorRef }[]} explained    behavior a 'does' claim covers
 * @property {BehaviorRef[]} unexplained       notable behavior no claim covers (the interesting list)
 * @property {{ statementId: string, behavior: BehaviorRef }[]} contradicted  a 'does-not' claim broken by observed behavior
 * @property {string[]} unobserved             'does' statement ids with no matching behavior (normal: the test may not reach them)
 * @property {import('../verdict/types.js').Finding[]} findings   rules over the above, origin 'compare'
 *           (e.g. CLAIM_CONTRADICTED HIGH, UNDECLARED_NETWORK MEDIUM, INJECTION_ATTEMPT HIGH)
 * @property {string[]} notes                  limits of THIS comparison, said out loud: claims unavailable, environment
 *           statements that strace cannot check, a run that was not provided, hints ignored as too broad.
 *           (A finding needs a severity, and "we could not check this" is not a severity. Mirrors Verdict.notes.)
 */

export const COMPARISON_SHAPE = {
  top: ['package', 'explained', 'unexplained', 'contradicted', 'unobserved', 'findings', 'notes'],
};

export const BEHAVIOR_SHAPE = {
  required: ['run', 'type', 'origin', 'summary', 'entry'],
  optional: ['via'],
};
