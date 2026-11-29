// Stage 8b (Jev): from a probability to a decision, and the rules Jev is NOT allowed to overrule.
//
//   pMalicious >= tBlock            -> BLOCK
//   pMalicious <= tAllow            -> ALLOW
//   anything in between             -> MANUAL_REVIEW   (the "I am not sure" band; a person looks)
//
// Defaults are deliberately lopsided. A wrong ALLOW lets malware run on a developer's machine with their
// tokens and SSH keys; a wrong BLOCK costs someone a few minutes. So ALLOW needs p <= 0.05 (Jev is at least
// 95% sure it is benign) and BLOCK needs p >= 0.90. Everything else is a review. These are starting values,
// not tuned numbers: once the eval runner produces labeled runs, pick tAllow from the measured false-ALLOW
// rate (the number that matters) and tBlock from how many reviews a person can handle.
//
// HARD OVERRIDES (the floor). Some signals come from the explainable rules, which a person can check line
// by line against the trace. If any of them fired, Jev's decision is at least MANUAL_REVIEW, never ALLOW:
//   - any HIGH finding in the rules verdict (credential access, persistence write, exfil pattern)
//   - any HIGH metadata finding (e.g. a typosquat the metadata stage is sure about)
//   - the comparison raised CLAIM_CONTRADICTED or INJECTION_ATTEMPT
//   - the claims stage found prompt-injection markers in the package text
// Why: the learned model is the newest and least-tested part of TASTER, and today its weights are fitted on
// three fixtures and synthetic profiles. A model can be wrong in ways nobody has seen yet; a rule that says
// "this script read ~/.ssh/id_rsa" cannot be wrong about what it saw. So Jev may move a package UP from the
// rules (SAFE-by-rules but scored as suspicious -> review) and may route a rules-MALICIOUS package to a
// person instead of an automatic block, but it can never turn a red flag into ALLOW. The floor does not
// produce BLOCK by itself: the rules' known false positives (an install script that runs npm, which reads
// ~/.npmrc) are exactly the cases where a calibrated model plus a human should beat a hard block.
//
// UNTIL CALIBRATED ON REAL DATA (CLAUDE.md principle 7, "no scores until there is data"): when the weights
// were not trained on labeled real runs, Jev's probability is not evidence of anything yet. Then Jev may only
// AGREE with the rules or ask for a person: if its threshold decision differs from the rules' own decision
// (SAFE->ALLOW, SUSPICIOUS->MANUAL_REVIEW, MALICIOUS->BLOCK), the result is MANUAL_REVIEW. This keeps the
// placeholder model from deciding anything on its own, while still showing where it disagrees.

export const DEFAULT_THRESHOLDS = Object.freeze({ tAllow: 0.05, tBlock: 0.9 });

/** @returns {'ALLOW'|'BLOCK'|'MANUAL_REVIEW'} */
export function thresholdDecision(p, t = DEFAULT_THRESHOLDS) {
  if (!(t.tAllow >= 0 && t.tAllow < t.tBlock && t.tBlock <= 1)) throw new Error(`thresholds must satisfy 0 <= tAllow < tBlock <= 1 (got ${t.tAllow}, ${t.tBlock})`);
  if (!Number.isFinite(p)) throw new Error(`pMalicious must be a finite number (got ${p})`);
  if (p >= t.tBlock) return 'BLOCK';
  if (p <= t.tAllow) return 'ALLOW';
  return 'MANUAL_REVIEW';
}

/** What the explainable rules alone would decide, in Jev's vocabulary. */
export const RULES_DECISION = Object.freeze({ SAFE: 'ALLOW', SUSPICIOUS: 'MANUAL_REVIEW', MALICIOUS: 'BLOCK' });

/**
 * The hard-override floor: reasons, from explainable stages, that forbid ALLOW.
 * @param {{ rulesVerdict?: import('../verdict/types.js').Verdict, metadata?: import('../metadata/types.js').MetadataReport,
 *           claims?: import('../claims/types.js').Claims, comparison?: import('../compare/types.js').Comparison }} inputs
 * @returns {string[]}   one line per reason; empty when nothing forbids ALLOW
 */
export function hardOverrides({ rulesVerdict, metadata, claims, comparison } = {}) {
  const reasons = [];
  const high = (fs) => [...new Set((fs ?? []).filter((f) => f.severity === 'HIGH').map((f) => f.rule))];
  const rh = high(rulesVerdict?.findings);
  if (rh.length) reasons.push(`rules HIGH finding: ${rh.join(', ')}`);
  const mh = high(metadata?.findings);
  if (mh.length) reasons.push(`metadata HIGH finding: ${mh.join(', ')}`);
  const cmp = [...new Set((comparison?.findings ?? []).map((f) => f.rule).filter((r) => r === 'CLAIM_CONTRADICTED' || r === 'INJECTION_ATTEMPT'))];
  if (cmp.length) reasons.push(`comparison finding: ${cmp.join(', ')}`);
  const inj = claims?.injectionSignals?.length ?? 0;
  if (inj) reasons.push(`${inj} prompt-injection marker(s) in the package text`);
  return reasons;
}

/**
 * The full decision policy.
 * @param {number} p                calibrated pMalicious
 * @param {Object} ctx
 * @param {string[]} ctx.overrides  from hardOverrides()
 * @param {'SAFE'|'SUSPICIOUS'|'MALICIOUS'|null} ctx.rulesVerdict
 * @param {boolean} ctx.calibratedOnRealData   false for placeholder weights: Jev may only agree with the rules or ask for review
 * @param {{ tAllow: number, tBlock: number }} [ctx.thresholds]
 * @returns {{ decision: 'ALLOW'|'BLOCK'|'MANUAL_REVIEW', byThreshold: string, notes: string[] }}
 */
export function decide(p, { overrides = [], rulesVerdict = null, calibratedOnRealData = false, thresholds = DEFAULT_THRESHOLDS } = {}) {
  const byThreshold = thresholdDecision(p, thresholds);
  let decision = byThreshold;
  const notes = [];
  if (overrides.length && decision === 'ALLOW') {
    decision = 'MANUAL_REVIEW';
    notes.push(`override: Jev scored this ALLOW (p=${p.toFixed(3)}), but explainable stages forbid ALLOW (${overrides.join('; ')}); raised to MANUAL_REVIEW`);
  }
  if (!calibratedOnRealData && rulesVerdict) {
    const rulesSays = RULES_DECISION[rulesVerdict];
    if (rulesSays && decision !== rulesSays && decision !== 'MANUAL_REVIEW') {
      notes.push(`placeholder weights: Jev says ${decision} but the rules say ${rulesVerdict} (${rulesSays}); an uncalibrated model may not decide alone, so MANUAL_REVIEW`);
      decision = 'MANUAL_REVIEW';
    }
  }
  return { decision, byThreshold, notes };
}
