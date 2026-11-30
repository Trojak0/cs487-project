// The pipeline's package bookkeeping: what the install left in node_modules, which of it is a direct
// dependency, and which install scripts belong to which package. Pure reads over attacker-controlled text
// (names, manifests, trace origins): every comparison is exact and nothing here executes anything.
import { readdirSync } from 'node:fs';
import { join, relative } from 'node:path';
import { readRegularFile } from '../trace/safe-read.js';

/**
 * Every package directory under node_modules, scoped and nested, with its parsed manifest. Identical
 * name@version copies (npm nests a second copy when hoisting conflicts) are one entry with several paths.
 * The name is the one npm installed it under (the directory), which is what require() resolves; the manifest's
 * own claim stays in `manifest`.
 *
 * A directory with no readable manifest is still a package: npm never installs one like that, but an install
 * script can delete or garble its own package.json afterwards, and require('<dir>') then still loads index.js.
 * Skipping it made the package (and everything nested under it) vanish from the later stages, so a
 * require()-time payload behind a deleted manifest passed. It is listed with manifest {} and manifestError set.
 *
 * Symlinks are not followed (Dirent.isDirectory() is false for them): no loops, and nothing outside the install
 * directory is read. A package that is itself a symlink (pnpm layouts) is therefore not listed; npm ci does not
 * make those.
 * @param {string} installDir
 * @returns {Array<{ name: string, version: string, dir: string, paths: string[], topLevel: boolean, manifest: any, manifestError: string|null }>}
 */
export function listPackages(installDir) {
  const byId = new Map();
  const visit = (dir, depth, scope = '') => {
    let entries;
    try { entries = readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      if (!e.isDirectory() || e.name.startsWith('.')) continue;
      if (e.name.startsWith('@')) { if (!scope) visit(join(dir, e.name), depth, `${e.name}/`); continue; }
      const pkgDir = join(dir, e.name);
      let manifest = null;
      // RT-10: read without following a symlink or blocking on a FIFO; a refused read is "unreadable", flagged below.
      try { manifest = JSON.parse(readRegularFile(join(pkgDir, 'package.json'), { maxBytes: 5_000_000 })); } catch { /* flagged below */ }
      const manifestError = !manifest || typeof manifest !== 'object' || Array.isArray(manifest) ? 'package.json is missing or unreadable after the install' : null;
      if (manifestError) manifest = {};
      const name = `${scope}${e.name}`;
      const version = typeof manifest.version === 'string' ? manifest.version : '0.0.0';
      const key = `${name}@${version}`;
      const rel = relative(installDir, pkgDir);
      if (byId.has(key)) byId.get(key).paths.push(rel);
      else byId.set(key, { name, version, dir: pkgDir, paths: [rel], topLevel: depth === 0, manifest, manifestError });
      visit(join(pkgDir, 'node_modules'), depth + 1);
    }
  };
  visit(join(installDir, 'node_modules'), 0);
  return [...byId.values()].sort((a, b) => a.name.localeCompare(b.name) || a.version.localeCompare(b.version));
}

/**
 * Direct dependencies of the project, by group (the first group that names one wins). Hostile names are fine
 * here: they are only compared. An array or other non-map group is ignored (its keys would be "0", "1").
 * @param {any} manifest
 * @returns {Map<string, string>}
 */
export function directDependencies(manifest) {
  const out = new Map();
  for (const group of ['dependencies', 'optionalDependencies', 'devDependencies']) {
    const deps = manifest?.[group];
    if (!deps || typeof deps !== 'object' || Array.isArray(deps)) continue;
    for (const name of Object.keys(deps)) if (!out.has(name)) out.set(name, group);
  }
  return out;
}

/**
 * The names a package's install scripts can carry in the trace: its install name and its manifest name.
 * npm labels a script with the MANIFEST name (npm_package_name), which differs from the directory name for an
 * alias (`"dep": "file:x.tgz"` or `npm:other@1`).
 * @param {{ name: string, manifest?: any }} p
 * @returns {string[]}
 */
export const scriptNamesOf = (p) => [...new Set([p.name, typeof p.manifest?.name === 'string' ? p.manifest.name : null].filter(Boolean))];

/**
 * Does a trace origin belong to one of these packages' own install scripts? The prefix is exact
 * ("lifecycle:<name>:"): names cannot contain ':', so "left" never matches "left-pad", and 'lifecycle:unknown'
 * (who did it is not known) belongs to nobody. Several names because of aliases (see scriptNamesOf).
 * @param {string|string[]} names
 * @returns {(origin: unknown) => boolean}
 */
export const ownScripts = (names) => {
  const prefixes = [names].flat().map((n) => `lifecycle:${n}:`);
  return (origin) => typeof origin === 'string' && prefixes.some((x) => origin.startsWith(x));
};

/**
 * The same Evidence, keeping only entries whose origin passes `keep`. Stats stay: they describe the whole trace.
 * @param {import('../trace/types.js').Evidence|null} ev
 * @param {(origin: string) => boolean} keep
 */
export function filterEvidence(ev, keep) {
  if (!ev) return null;
  return { ...ev, processes: ev.processes.filter((x) => keep(x.origin)), files: ev.files.filter((x) => keep(x.origin)),
    network: ev.network.filter((x) => keep(x.origin)), dns: ev.dns.filter((x) => keep(x.origin)) };
}
