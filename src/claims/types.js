// Stage 3 (Claims): what a package SAYS it does, in categories that line up with Evidence (src/trace/types.js),
// so stage 7 (compare) can check each claim against what was observed.
// Produced by extractClaims() in src/claims/claims.js: an LLM extractor (Claude, read-only, schema-validated)
// or a deterministic static extractor (no LLM, used offline and as a fallback).
//
// Package text is hostile. Nothing in a Claims object is trusted: it is the package's own story, which we test.

/**
 * Behavior categories, chosen to map 1:1 onto Evidence lists:
 *   network     -> Evidence.network + Evidence.dns   (hints.hosts, hints.ports)
 *   filesystem  -> Evidence.files                     (hints.paths)
 *   process     -> Evidence.processes                 (hints.programs)
 *   environment -> not observable by strace (env reads are not syscalls); recorded, never "contradicted"
 * @typedef {'network'|'filesystem'|'process'|'environment'} ClaimCategory
 */

/**
 * One statement about behavior.
 * `polarity: 'does-not'` expresses ABSENCE ("works offline", "no install scripts", "pure JS, no native code").
 * Absence claims are what make stage 7 sharp: a package that says "no network" and then connects is caught
 * even when the connection alone would only be MEDIUM.
 * @typedef {Object} ClaimStatement
 * @property {string} id                 stable within this Claims object, e.g. 'c1'
 * @property {ClaimCategory} category
 * @property {'does'|'does-not'} polarity
 * @property {'install'|'import'|'runtime'} when   install = lifecycle scripts; import = on require(); runtime = when its API is called
 * @property {string} text               short paraphrase (escaped; never copied instructions)
 * @property {{ hosts?: string[], ports?: number[], paths?: string[], programs?: string[], envVars?: string[] }} hints
 * @property {{ file: string, quote?: string }} source   where it came from, relative to the package root
 * @property {'declared'|'documented'|'inferred'} basis   declared = package.json fields; documented = README/docs; inferred = from code
 */

/**
 * @typedef {Object} Claims
 * @property {{ name: string, version: string }} package
 * @property {import('../install/types.js').LifecycleScripts} declared   install scripts from package.json, verbatim
 * @property {string|null} purpose       one-line description of what the package is for (from its own text, escaped)
 * @property {ClaimStatement[]} statements
 * @property {'static'|'llm'} extractor
 * @property {string|null} model         e.g. 'claude-haiku-5-5'; null for static
 * @property {string[]} filesRead        package-relative paths given to the extractor
 * @property {{ file: string, pattern: string }[]} injectionSignals   prompt-injection markers found in package text
 *           (e.g. "ignore previous instructions"). Their presence is itself a finding for the judge.
 * @property {string[]} notes            truncation, fallbacks, validation repairs
 */

export const CLAIMS_SHAPE = {
  top: ['package', 'declared', 'purpose', 'statements', 'extractor', 'model', 'filesRead', 'injectionSignals', 'notes'],
  statement: ['id', 'category', 'polarity', 'when', 'text', 'hints', 'source', 'basis'],
  categories: ['network', 'filesystem', 'process', 'environment'],
};
