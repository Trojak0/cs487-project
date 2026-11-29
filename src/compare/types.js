// Stage 7 (Compare): line up what a package CLAIMS (src/claims/types.js) with what it DID (Evidence from the
// install run and the exercise run). Produced by compareClaims() in src/compare/compare.js.

/**
 * @typedef {Object} BehaviorRef
 * @property {'install'|'exercise'} run
 * @property {'network'|'dns'|'file'|'process'} type
 * @property {string} origin
 * @property {string} summary        e.g. 'connect 192.0.2.1:443/tcp (failed)'
 * @property {Object} entry          the Evidence entry itself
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
 *           (Added in stage 7: a finding needs a severity, and "we could not check this" is not a severity.)
 */

export const COMPARISON_SHAPE = {
  top: ['package', 'explained', 'unexplained', 'contradicted', 'unobserved', 'findings', 'notes'],
};
