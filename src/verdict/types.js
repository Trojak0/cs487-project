// The Verdict contract: what a judge returns. The rules judge (verdict.js) produces it today; the learned
// judge should return the same shape so the two can be compared on the same samples.

/**
 * @typedef {Object} Finding
 * @property {string} rule        e.g. 'CRED_ACCESS'
 * @property {'HIGH'|'MEDIUM'|'LOW'} severity
 * @property {string} origin      the install script that did it (see Origin in src/trace/types.js)
 * @property {string} summary     one line a person can read
 * @property {Object[]} evidence  the entries that triggered it, each tagged with type: 'file' | 'network' | 'dns' | 'process'
 */

/**
 * @typedef {Object} Verdict
 * @property {'SAFE'|'SUSPICIOUS'|'MALICIOUS'|'UNKNOWN'} verdict
 *           UNKNOWN: the install did not complete cleanly and nothing was found, so there is no evidence either
 *           way. Never SAFE. A person (or a retry) has to look. Findings still win over a failed install.
 * @property {Finding[]} findings   highest severity first
 * @property {string[]} notes       things that make the verdict less trustworthy (failed install, wide trace scope, unparsed lines, nothing ran)
 */

/**
 * How the install that produced the evidence went. judge() requires it; build it with installOutcome(installResult).
 * @typedef {Object} InstallOutcome
 * @property {boolean} ok        installed cleanly AND a trace exists AND it did not time out
 * @property {string} [reason]   why not, when ok is false
 * @property {object} [installResult]  the InstallResult it was built from; judge() uses it for the trace-integrity checks (RT-7)
 */

export const VERDICT_SHAPE = {
  top: ['verdict', 'findings', 'notes'],
  finding: ['rule', 'severity', 'origin', 'summary', 'evidence'],
};
