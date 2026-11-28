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
 * @property {'SAFE'|'SUSPICIOUS'|'MALICIOUS'} verdict
 * @property {Finding[]} findings   highest severity first
 * @property {string[]} notes       things that make the verdict less trustworthy (wide trace scope, unparsed lines, nothing ran)
 */

export const VERDICT_SHAPE = {
  top: ['verdict', 'findings', 'notes'],
  finding: ['rule', 'severity', 'origin', 'summary', 'evidence'],
};
