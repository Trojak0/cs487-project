// Stage 3: extractClaims(). What does the package SAY it does, and what does its code appear to do?
// Contract: src/claims/types.js. Design and threat model: docs/design-claims.md.
//
//   bundle (bundle.js)  ->  injection scan (injection.js)  ->  static extractor (static.js)
//
// This is the deterministic half (stage 3a). The model half (3b) plugs in after the static extractor and
// falls back to it on ANY failure, so what is here is also the fallback. Deterministic facts (declared
// install scripts, injection signals, static code findings) are always included, so a model can add detail
// later but never erase them.
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { buildBundle, safePath } from './bundle.js';
import { scanInjection } from './injection.js';
import { declaredStatements, lifecycleOf, staticStatements } from './static.js';
import { escapeText } from './text.js';

// npm's rules for a package name (lowercase, url-safe, optional @scope/). Checked before the name is used
// to build a path: a manifest name of "../../x" must not walk us out of node_modules.
const NPM_NAME = /^(@[a-z0-9-~][a-z0-9-._~]*\/)?[a-z0-9-~][a-z0-9-._~]*$/;

/**
 * Where the package's own files are, for an InstallResult. For a tarball install the package is
 * installDir/node_modules/<name>; for a project source it is the project itself (installDir holds its
 * package.json).
 * @param {import('../install/types.js').InstallResult} r
 */
export function packageDirOf(r) {
  const name = r.manifest?.name;
  if (typeof name === 'string' && NPM_NAME.test(name) && !name.split('/').includes('..')) {
    const p = safePath(r.installDir, `node_modules/${name}/package.json`);
    if (!('refused' in p)) return join(r.installDir, 'node_modules', name);
  }
  return r.installDir;
}

/** Statements in, statements with ids out: d = declared (package.json), s = static (code and README). */
function withIds(groups) {
  const out = [];
  for (const [prefix, list] of groups) list.forEach((s, i) => out.push({ id: `${prefix}${i + 1}`, ...s }));
  return out;
}

/**
 * @param {import('../install/types.js').InstallResult | string} input  an InstallResult, or a package directory
 * @param {{ limits?: Partial<import('./bundle.js').DEFAULT_LIMITS> }} [opts]
 * @returns {Promise<import('./types.js').Claims>}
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
  const stat = staticStatements(bundle.files, manifest);
  notes.push(...stat.notes);
  return {
    package: { name: escapeText(manifest.name ?? 'unknown', 214), version: escapeText(manifest.version ?? '0.0.0', 64) },
    declared: lifecycle,
    purpose: typeof manifest.description === 'string' ? escapeText(manifest.description) || null : null,
    statements: withIds([['d', declaredStatements(lifecycle)], ['s', stat.statements]]),
    extractor: 'static', model: null,
    filesRead: bundle.files.map((f) => f.path),
    injectionSignals: scanInjection(bundle.files),
    notes,
  };
}
