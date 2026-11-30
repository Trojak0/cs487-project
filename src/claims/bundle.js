// Stage 3, step 1: choose which of a package's files the claims extractors get to see.
//
// The bundle is the ONLY package content that reaches the model (and the static extractor), so two things
// matter here:
//   - Pick the files where claims and behavior live: package.json (declared scripts), the install-script
//     files (what runs at install), the entry point (what runs on require), the README (what it SAYS it
//     does), then a few other top-level .js files.
//   - Read them safely. Paths come from the package (main, exports, script strings), so a hostile
//     package.json can say "main": "../../../../etc/shadow" or ship a symlink README.md -> ~/.ssh/id_rsa.
//     Every path is resolved, must stay inside the package directory, and every component is lstat'ed:
//     symlinks are refused outright (we never follow them), as are non-regular files.
// Nothing is dropped silently. Every truncation and every skipped file becomes a note, so the judge (and a
// human) can see what the extractor did NOT look at.
import { lstatSync, readdirSync, readFileSync } from 'node:fs';
import { isAbsolute, join, relative, resolve, sep } from 'node:path';
import { escapeText, fileLabel } from './text.js';

export const DEFAULT_LIMITS = {
  maxFileBytes: 24_000,   // ~6K tokens: enough for a README or a real entry file, cheap on Haiku
  maxTotalBytes: 96_000,  // ~25K tokens per package, well under the 100K long-context price tier
  maxExtraJs: 4,          // other top-level .js files beyond the named ones
  maxExports: 4,          // entries taken from an "exports" map
};

// A line this long, in a file with this little whitespace, is generated or minified code. Showing it wastes
// the token budget and the model cannot read it reliably anyway, so it is noted and not shown.
const MINIFIED_LINE = 1000;
const MINIFIED_WS_RATIO = 0.10; // hand-written JS is ~20-30% whitespace (indentation); minified output a few percent
const MIN_FRAGMENT = 256;

/**
 * Resolve a package-relative path and check it is safe to read: inside `root`, no symlink anywhere on the
 * way, a regular file. Returns the absolute path, or { refused: reason }.
 * @param {string} root  package directory (absolute)
 * @param {string} rel   package-controlled relative path
 * @returns {{ abs: string, rel: string } | { refused: string }}
 */
export function safePath(root, rel) {
  if (typeof rel !== 'string' || rel === '' || rel.includes('\0')) return { refused: 'not a usable path' };
  if (isAbsolute(rel)) return { refused: 'absolute path' };
  const rootAbs = resolve(root);
  const abs = resolve(rootAbs, rel);
  const r = relative(rootAbs, abs);
  // relative() starting with '..' (or being absolute, on another drive) means abs is outside root.
  if (r === '' || r === '..' || r.startsWith('..' + sep) || isAbsolute(r)) return { refused: 'outside the package directory' };
  // lstat every component, not just the last: a symlinked directory (lib -> /etc) escapes just as well.
  let cur = rootAbs;
  for (const part of r.split(sep)) {
    cur = join(cur, part);
    let st;
    try { st = lstatSync(cur); } catch { return { refused: 'does not exist' }; }
    if (st.isSymbolicLink()) return { refused: 'symlink (never followed)' };
    if (cur !== abs && !st.isDirectory()) return { refused: 'not a directory on the way' };
    if (cur === abs && !st.isFile()) return { refused: 'not a regular file' };
  }
  return { abs, rel: r.split(sep).join('/') };
}

/** Binary if it has a NUL byte early on (the same test git and grep use). */
function looksBinary(buf) {
  return buf.subarray(0, 8192).includes(0);
}

/** Minified or generated: some very long line, with almost no whitespace in the file. */
export function looksMinified(text) {
  const lines = text.split('\n');
  if (!lines.some((l) => l.length > MINIFIED_LINE)) return false;
  const ws = (text.match(/\s/g) ?? []).length;
  return ws / Math.max(1, text.length) < MINIFIED_WS_RATIO;
}

/**
 * File names an install script runs, from its command string: `node postinstall.js`, `node scripts/x`,
 * `sh ./setup.sh`. Only the obvious forms; anything cleverer is still visible verbatim in package.json.
 * @param {string|null} script
 */
export function scriptFiles(script) {
  if (typeof script !== 'string') return [];
  const out = [];
  for (const tok of script.split(/[\s;&|()<>'"`]+/)) {
    if (!tok || tok.startsWith('-') || tok.includes('$')) continue;
    if (/\.(c|m)?js$|\.sh$/i.test(tok)) out.push(tok);
  }
  // `node scripts/build` (no extension): node resolves it as scripts/build.js
  const m = /\bnode\s+(?:-[^\s]+\s+)*([^\s;&|-][^\s;&|]*)/.exec(script);
  if (m && !/\.\w+$/.test(m[1])) out.push(m[1], `${m[1]}.js`, `${m[1]}/index.js`);
  return [...new Set(out)];
}

/** String targets inside an "exports" field (any nesting: conditions, subpaths). */
function exportTargets(exp, out = []) {
  if (typeof exp === 'string') out.push(exp);
  else if (Array.isArray(exp)) exp.forEach((e) => exportTargets(e, out));
  else if (exp && typeof exp === 'object') Object.values(exp).forEach((e) => exportTargets(e, out));
  return out;
}

/**
 * Build the bundle of files shown to the extractors.
 * @param {string} dir  the package directory
 * @param {{ manifest?: Object, lifecycle?: import('../install/types.js').LifecycleScripts, limits?: Partial<typeof DEFAULT_LIMITS> }} [opts]
 * @returns {{ files: { path: string, label: string, role: string, text: string, truncated: boolean, bytes: number }[], notes: string[] }}
 *   path is package-relative with '/' separators. Notes are escaped.
 */
export function buildBundle(dir, opts = {}) {
  const limits = { ...DEFAULT_LIMITS, ...(opts.limits ?? {}) };
  const manifest = opts.manifest ?? {};
  const lifecycle = opts.lifecycle ?? {};
  const notes = [];
  const files = [];
  const seen = new Set();
  let total = 0;
  const note = (s) => notes.push(escapeText(s, 300));

  // Candidates in priority order: if the total budget runs out, it is the extras that go first.
  /** @type {{ rel: string, role: string, quiet?: boolean }[]} */
  const cands = [{ rel: 'package.json', role: 'manifest' }];
  for (const ev of ['preinstall', 'install', 'postinstall']) {
    const guesses = scriptFiles(lifecycle[ev]);
    // Extension-less guesses (node scripts/build -> build.js | build/index.js): only one of them exists.
    guesses.forEach((g) => cands.push({ rel: g, role: `install-script:${ev}`, quiet: guesses.length > 1 }));
  }
  const main = typeof manifest.main === 'string' ? manifest.main : 'index.js';
  // No "main" means node falls back to index.js; its absence then is normal, not worth a note.
  cands.push({ rel: main, role: 'main', quiet: typeof manifest.main !== 'string' });
  if (!/\.\w+$/.test(main)) cands.push({ rel: `${main}.js`, role: 'main', quiet: true }, { rel: `${main}/index.js`, role: 'main', quiet: true });
  let topNames = [];
  try { topNames = readdirSync(dir).sort(); } catch (e) { note(`cannot list the package directory: ${e.code ?? e.message}`); }
  for (const n of topNames) if (/^readme(\.|$)/i.test(n)) cands.push({ rel: n, role: 'readme' });
  const targets = [...new Set(exportTargets(manifest.exports))];
  // Type declarations describe the API, not behavior, and are often the largest files in a package.
  const typeDecls = targets.filter((t) => /\.d\.[cm]?ts$/i.test(t));
  if (typeDecls.length) note(`exports: ${typeDecls.length} type declaration file(s) not shown (no behavior in them)`);
  const exportsList = targets.filter((t) => !t.includes('*') && !typeDecls.includes(t));
  exportsList.slice(0, limits.maxExports).forEach((t) => cands.push({ rel: t, role: 'exports' }));
  if (exportsList.length > limits.maxExports) note(`exports: ${exportsList.length - limits.maxExports} more entries not shown`);
  const extras = topNames.filter((n) => /\.(c|m)?js$/i.test(n));
  let extraTaken = 0, extraLeft = 0;

  const take = (rel, role, quiet) => {
    const p = safePath(dir, rel);
    if ('refused' in p) {
      if (!quiet || p.refused !== 'does not exist') note(`${rel} (${role}): not read, ${p.refused}`);
      return false;
    }
    if (seen.has(p.rel)) return false;
    seen.add(p.rel);
    if (p.rel.split('/').includes('node_modules')) { note(`${p.rel}: skipped, inside node_modules`); return false; }
    let buf;
    try { buf = readFileSync(p.abs); } catch (e) { note(`${p.rel}: not read, ${e.code ?? e.message}`); return false; }
    if (looksBinary(buf)) { note(`${p.rel}: binary, not shown`); return false; }
    let text = buf.toString('utf8');
    // Only code is tested for minification: a README written as one long paragraph is still prose.
    if (/\.(c|m)?js$/i.test(p.rel) && looksMinified(text)) { note(`${p.rel}: minified, not shown (${buf.length} bytes)`); return false; }
    const room = Math.min(limits.maxFileBytes, limits.maxTotalBytes - total);
    // A few hundred bytes of a file tell the model nothing and invite a wrong guess; say it was not shown.
    if (room < Math.min(MIN_FRAGMENT, buf.length)) { note(`${p.rel} (${role}): not shown, total size budget (${limits.maxTotalBytes} bytes) used up`); return false; }
    let truncated = false;
    if (Buffer.byteLength(text) > room) {
      // Cut by bytes, then drop a partial trailing character (U+FFFD) rather than show a broken one.
      text = buf.subarray(0, room).toString('utf8').replace(/\uFFFD+$/, '');
      truncated = true;
      note(`${p.rel}: truncated, shown ${room} of ${buf.length} bytes`);
    }
    total += Buffer.byteLength(text);
    files.push({ path: p.rel, label: fileLabel(p.rel), role, text, truncated, bytes: buf.length });
    return true;
  };

  for (const c of cands) take(c.rel, c.role, c.quiet);
  for (const n of extras) {
    if (seen.has(n)) continue;
    if (extraTaken >= limits.maxExtraJs) { extraLeft++; continue; }
    if (take(n, 'extra')) extraTaken++;
  }
  if (extraLeft) note(`${extraLeft} more top-level .js file(s) not shown (limit ${limits.maxExtraJs})`);
  return { files, notes };
}
