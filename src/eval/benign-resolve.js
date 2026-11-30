// Benign half, step 1: turn the popular-package names into pinned CANDIDATES (version, integrity, whether the package
// declares an install script). The draw (step 2) then reads only the file this writes, so it is deterministic: the
// registry's state at one moment is frozen in a committed file, and anyone can redo the draw from it.
//
// Everything the registry says is hostile data. Only booleans and strictly validated strings are kept: never a script
// body, a description or a deprecation message. A document for a different name is refused, so a redirect or a lie
// cannot be pinned under our name. Failing loud: a network error is retried and then recorded as an ERROR, and a
// results file with any error is never written (a rate limit must not quietly turn into "package missing").
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, renameSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { printable } from '../cli/render.js';
import { cleanText } from './fetch.js';

const REGISTRY = 'https://registry.npmjs.org';
// npm names: lowercase for new packages, but legacy ones (JSONStream) keep capitals. No slash except after a scope.
const NAME = /^(?:@[A-Za-z0-9][A-Za-z0-9._~-]*\/)?[A-Za-z0-9][A-Za-z0-9._~-]*$/;
const VERSION = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const INTEGRITY = /^sha512-[A-Za-z0-9+/]{86}==$/;
const INSTALL_SCRIPTS = ['preinstall', 'install', 'postinstall'];
const MAX_BODY = 5 * 1024 * 1024;
const BACKOFF_MS = [500, 2000];

export const validName = (n) => typeof n === 'string' && n.length <= 214 && NAME.test(n);

/** The registry document for a package's latest version. A name steers a URL, so it is validated first. */
export function registryUrl(name) {
  if (!validName(name)) throw new Error(`not a package name: ${printable(String(name)).slice(0, 80)}`);
  return `${REGISTRY}/${name.replace('/', '%2F')}/latest`;
}

export const validVersion = (v) => typeof v === 'string' && VERSION.test(v);

const unresolved = (name, reason) => ({ status: 'unresolved', name: cleanText(name), reason });

/**
 * One version document becomes a candidate, or an explained refusal.
 * @param {string} name  the name we asked for
 * @param {any} d        the registry's JSON body
 */
export function candidateFromVersionDoc(name, d) {
  if (!d || typeof d !== 'object' || Array.isArray(d)) return unresolved(name, 'response is not an object');
  if (d.name !== name) return unresolved(name, 'document is for a different name');
  if (!validVersion(d.version)) return unresolved(name, 'version is not a plain version');
  const integrity = d.dist?.integrity;
  if (typeof integrity !== 'string' || !INTEGRITY.test(integrity)) return unresolved(name, 'no sha512 integrity');
  const s = d.scripts && typeof d.scripts === 'object' && !Array.isArray(d.scripts) ? d.scripts : {};
  // A script counts as declared only if it is a non-empty string: npm would run nothing for an empty one.
  const scripts = Object.fromEntries(INSTALL_SCRIPTS.map((k) => [k, typeof s[k] === 'string' && s[k].trim() !== '']));
  return {
    status: 'ok', name, version: d.version, integrity,
    declaresInstallScript: Object.values(scripts).some(Boolean),
    scripts,
    gypfile: d.gypfile === true,
    deprecated: typeof d.deprecated === 'string' && d.deprecated !== '',
  };
}

/** The real registry call. Network errors throw (resolveAll retries); a bad or oversized body is just `null`. */
export async function defaultFetchDoc(url) {
  const res = await fetch(url, { headers: { accept: 'application/json' }, signal: AbortSignal.timeout(15_000) });
  const text = await res.text();
  let body = null;
  if (text.length <= MAX_BODY) {
    try { body = JSON.parse(text); } catch { body = null; }
  }
  return { status: res.status, body };
}

const COUNT_KEYS = ['ok', 'not-found', 'error', 'unresolved'];
const countsOf = (candidates) => Object.fromEntries(COUNT_KEYS.map((k) => [k, candidates.filter((c) => c.status === k).length]));

/**
 * Resolve every name, strictly one at a time (polite to the registry, and the order of the file is the order of
 * the names). A 404 is final (not-found); any other failure is retried twice with a growing wait, then recorded as an
 * error.
 * @param {string[]} names
 * @param {{ fetchDoc?: (url: string) => Promise<{status:number, body:any}>, sleep?: (ms:number) => Promise<void>, log?: (l:string) => void }} [o]
 */
export async function resolveAll(names, { fetchDoc = defaultFetchDoc, sleep = (ms) => new Promise((r) => setTimeout(r, ms)), log = () => {} } = {}) {
  const urls = names.map(registryUrl); // refuses a bad name before any request
  if (new Set(names).size !== names.length) throw new Error('the name list has a repeated name');
  const candidates = [];
  for (let i = 0; i < names.length; i++) {
    const name = names[i];
    let c = null, reason = '';
    for (let attempt = 0; attempt <= BACKOFF_MS.length && !c; attempt++) {
      if (attempt > 0) await sleep(BACKOFF_MS[attempt - 1]);
      try {
        const r = await fetchDoc(urls[i]);
        if (r.status === 404) c = { status: 'not-found', name };
        else if (r.status === 200) c = candidateFromVersionDoc(name, r.body);
        else reason = `http ${r.status}`;
      } catch (e) {
        reason = cleanText(e?.message ?? e);
      }
    }
    if (!c) c = { status: 'error', name, reason };
    candidates.push(c);
    log(printable(`[${i + 1}/${names.length}] ${name.padEnd(32)} ${c.status}${c.reason ? ` (${c.reason})` : ''}`));
  }
  return { candidates, counts: countsOf(candidates) };
}

/** A file with any ERROR in it must not be written: a name we could not reach is not a name that does not exist. */
export function assertComplete(candidates) {
  const bad = candidates.filter((c) => c.status === 'error');
  if (bad.length) {
    throw new Error(`resolve incomplete: ${bad.length} name(s) could not be reached (${bad.slice(0, 10).map((c) => cleanText(c.name)).join(', ')}${bad.length > 10 ? ', ...' : ''}); nothing written, run it again`);
  }
}

/** The committed file. `namesSha256` ties it to the exact name list (order included) it was resolved from. */
export function buildCandidatesFile({ names, candidates, resolvedAt }) {
  return {
    version: 1,
    registry: REGISTRY,
    resolvedAt,
    namesSha256: createHash('sha256').update(JSON.stringify(names)).digest('hex'),
    counts: countsOf(candidates),
    candidates,
  };
}

export function parseResolveArgs(argv) {
  const out = { out: 'datasets/benign-candidates.json', force: false };
  for (const a of argv) {
    if (a.startsWith('--out=')) {
      out.out = a.slice('--out='.length);
      if (!out.out) throw new Error('--out= must not be empty');
    } else if (a === '--force') out.force = true;
    else throw new Error(`unknown option ${a}`);
  }
  return out;
}

/** Write beside, then rename. A committed dataset never changes silently: an existing file needs --force. */
export function writeCandidatesFile(out, file, { force }) {
  if (existsSync(out) && !force) throw new Error(`${out} exists; it is a committed dataset, pass --force to replace it`);
  mkdirSync(dirname(out), { recursive: true });
  const tmp = `${out}.tmp`;
  writeFileSync(tmp, `${JSON.stringify(file, null, 2)}\n`);
  renameSync(tmp, out);
}
