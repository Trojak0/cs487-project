// Stage 2 (Metadata): the contract for static, no-execution checks on a package's manifest and name.
// Produced by checkMetadata() in src/metadata/metadata.js. Read by the CLI and by the Jev judge.

/**
 * One metadata finding. Same spirit as a verdict Finding (rule, severity, summary, evidence) but there is no
 * install script behind it, so `origin` is 'metadata'.
 * @typedef {Object} MetadataFinding
 * @property {string} rule        e.g. 'TYPOSQUAT', 'INSTALL_SCRIPT_DECLARED', 'NO_REPOSITORY'
 * @property {'HIGH'|'MEDIUM'|'LOW'|'INFO'} severity
 * @property {'metadata'} origin
 * @property {string} summary     one line a person can read (package-controlled text escaped)
 * @property {Object} evidence    the facts behind it, e.g. { name, closest: 'lodash', distance: 1 }
 */

/**
 * @typedef {Object} MetadataReport
 * @property {{ name: string, version: string }} package
 * @property {MetadataFinding[]} findings   highest severity first
 * @property {Object} signals   raw, unjudged facts the Jev judge can use as features:
 *           { hasInstallScript: boolean, installScripts: string[], hasRepository: boolean, hasAuthor: boolean,
 *             hasLicense: boolean, typosquatOf: string|null, nameDistance: number|null, dependencyCount: number,
 *             scoped: boolean }
 */

export const METADATA_SHAPE = {
  top: ['package', 'findings', 'signals'],
  finding: ['rule', 'severity', 'origin', 'summary', 'evidence'],
  signals: ['hasInstallScript', 'installScripts', 'hasRepository', 'hasAuthor', 'hasLicense', 'typosquatOf', 'nameDistance', 'dependencyCount', 'scoped'],
};
