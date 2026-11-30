// Stage 3: extractClaims(). What does the package SAY it does, and what does its code appear to do?
// Contract: src/claims/types.js. Design and threat model: docs/design-claims.md.
//
//   bundle (bundle.js)  ->  injection scan (injection.js)  ->  static extractor (static.js)
//                                                          \->  LLM extractor (llm.js + validate.js), if allowed
//                                                               falls back to static on ANY failure
// The output is the same Claims shape either way. Deterministic facts (declared install scripts, injection
// signals, the static code findings) are always included, so the model can add detail but never erase them.
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { callJson, llmAvailable, DEFAULT_MODEL } from '../llm/claude.js';
import { buildBundle, safePath } from './bundle.js';
import { classifyInjection } from './injection.js';
import { declaredStatements, lifecycleOf, staticStatements } from './static.js';
import { LLM_SCHEMA, boundaryToken, systemPrompt, userPrompt } from './llm.js';
import { validateLlmClaims } from './validate.js';
import { escapeText } from './text.js';
import { isPackageName } from '../install/package-name.js';

/**
 * The package's own directory for a tarball install: installDir/node_modules/<name>, or null when the name is not
 * a valid package name or that directory has no readable package.json (missing, symlinked, outside). Strict on
 * purpose: callers that must NOT fall back to the whole install directory (the exercise generator) use this.
 * @param {import('../install/types.js').InstallResult} r
 * @returns {string|null}
 */
export function strictPackageDir(r) {
  const name = r.manifest?.name;
  if (!isPackageName(name)) return null;
  const p = safePath(r.installDir, `node_modules/${name}/package.json`);
  return 'refused' in p ? null : join(r.installDir, 'node_modules', name);
}

/**
 * Where the package's own files are, for an InstallResult. For a tarball install the package is
 * installDir/node_modules/<name>; for a project source it is the project itself (installDir holds its
 * package.json).
 * @param {import('../install/types.js').InstallResult} r
 */
export function packageDirOf(r) {
  return strictPackageDir(r) ?? r.installDir;
}

/** Statements in, statements with ids out: d = declared (package.json), s = static, c = model. */
function withIds(groups) {
  const out = [];
  for (const [prefix, list] of groups) list.forEach((s, i) => out.push({ id: `${prefix}${i + 1}`, ...s }));
  return out;
}

/**
 * Static statements the model did not already make, matched loosely (same category, polarity, file and
 * basis). The model often says 'import' where the regex can only say 'runtime', so `when` is not compared.
 */
function notCoveredBy(modelStatements, staticList) {
  const key = (s) => `${s.category}|${s.polarity}|${s.source.file}|${s.basis}`;
  const have = new Set(modelStatements.map(key));
  return staticList.filter((s) => !have.has(key(s)));
}

/**
 * @param {import('../install/types.js').InstallResult | string} input  an InstallResult, or a package directory
 * @param {{ llm?: boolean, client?: any, model?: string, ledger?: string, withUsage?: boolean,
 *           limits?: Partial<import('./bundle.js').DEFAULT_LIMITS> }} [opts]
 *        llm: false forces the static extractor (so does TASTER_NO_LLM=1). client: an injected fake for
 *        tests (then no key is needed and nothing is written to the spend ledger).
 * @returns {Promise<import('./types.js').Claims & { _llm?: { usage: Object, usd: number, ms: number } }>}
 *          `_llm` is NOT part of the contract: a non-enumerable property (so JSON and key checks never see it),
 *          set only with opts.withUsage, for the live-run script's cost and latency table. `raw` is the
 *          model's reply before validation, saved so validation changes can be replayed on real output.
 */
export async function extractClaims(input, opts = {}) {
  const notes = [];
  let dir, manifest, lifecycle;
  if (typeof input === 'string') {
    dir = input;
    const p = safePath(dir, 'package.json');
    manifest = {};
    if ('refused' in p) notes.push(`package.json: not read, ${p.refused}`);
    else {
      try { manifest = JSON.parse(readFileSync(p.abs, 'utf8')); } catch { notes.push('package.json: not valid JSON'); }
    }
    if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) manifest = {};
    lifecycle = lifecycleOf(manifest);
  } else {
    dir = packageDirOf(input);
    manifest = input.manifest ?? {};
    // The InstallResult's lifecycle is what stage 1 recorded; use it so stages agree on the same facts.
    lifecycle = input.lifecycle ?? lifecycleOf(manifest);
  }

  const bundle = buildBundle(dir, { manifest, lifecycle, limits: opts.limits });
  notes.push(...bundle.notes);
  if (Array.isArray(manifest.bundleDependencies ?? manifest.bundledDependencies) || existsSync(join(dir, 'node_modules'))) {
    notes.push('dependencies (bundled or installed) are not part of these claims; each package gets its own');
  }
  const { signals: injectionSignals, weak } = classifyInjection(bundle.files);
  // Odd characters with no instruction-like text beside them: reported, but not an injection attempt (injection.js).
  for (const w of weak) { // already one entry per (file, pattern)
    notes.push(escapeText(`${escapeText(w.file, 120)}: ${w.pattern} found, not treated as an injection attempt on its own (no instruction-like text in the same file)`, 300));
  }
  const declared = declaredStatements(lifecycle);
  const stat = staticStatements(bundle.files, manifest);
  notes.push(...stat.notes);

  const base = {
    package: { name: escapeText(manifest.name ?? 'unknown', 214), version: escapeText(manifest.version ?? '0.0.0', 64) },
    declared: lifecycle,
    filesRead: bundle.files.map((f) => f.label),
    injectionSignals,
  };
  const staticPurpose = typeof manifest.description === 'string' ? escapeText(manifest.description) || null : null;
  const staticResult = (why) => {
    if (why) notes.push(escapeText(`static extractor used: ${why}`, 300));
    return {
      ...base, purpose: staticPurpose,
      statements: withIds([['d', declared], ['s', stat.statements]]),
      extractor: 'static', model: null, notes,
    };
  };

  if (opts.llm === false) return staticResult(null);
  if (process.env.TASTER_NO_LLM === '1') return staticResult('TASTER_NO_LLM=1');
  if (!opts.client && !llmAvailable()) return staticResult('no API key');
  if (!bundle.files.length) return staticResult('no readable files to show the model');

  let reply;
  try {
    const token = boundaryToken(bundle.files);
    reply = await callJson({
      purpose: 'claims', system: systemPrompt(token), user: userPrompt(bundle.files, token), schema: LLM_SCHEMA,
      maxTokens: 4000, model: opts.model, client: opts.client, ledger: opts.ledger,
    });
  } catch (e) {
    return staticResult(`LLM call failed (${e.message})`);
  }
  let v;
  try {
    v = validateLlmClaims(reply.data, bundle.files);
  } catch (e) {
    return staticResult(`model reply rejected (${e.message})`);
  }
  notes.push(...v.notes, ...v.suspicions.map((s) => `model suspicion: ${s}`));
  const extra = notCoveredBy(v.statements, stat.statements);
  if (extra.length) notes.push(`${extra.length} static finding(s) the model did not report were kept (ids s*)`);
  const claims = {
    ...base,
    purpose: v.purpose ?? staticPurpose,
    statements: withIds([['d', declared], ['c', v.statements], ['s', extra]]),
    extractor: 'llm', model: reply.model ?? opts.model ?? DEFAULT_MODEL, notes,
  };
  if (opts.withUsage) Object.defineProperty(claims, '_llm', { value: { usage: reply.usage, usd: reply.usd, ms: reply.ms, raw: reply.data }, enumerable: false });
  return claims;
}
