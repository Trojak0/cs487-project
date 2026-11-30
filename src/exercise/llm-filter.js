// Stage 4c, part 2: the static filter for the MODEL-WRITTEN test program. Ported unchanged in its rules from
// Adam's llm-generator.js (read in full); the tests are ported with it and extended with our own bypass probes.
//
// What the filter is for. The program runs in the SAME process as the package, so anything the program itself
// does is attributed to the package. A README that prompt-injects the model into writing `read ~/.ssh/id_rsa`
// would frame an innocent package as MALICIOUS. The sandbox contains the damage (no egress, scratch-only
// writes) but not the framing. So the filter rejects programs that do what the rules flag, and the caller falls
// back to the template. A rejection costs nothing but the model's extra coverage.
//
// What it is not. It is regexes over source text, a lint, not a proof. Obfuscated code can get past it (RT-3
// found two bypasses); the sandbox, not the filter, is the safety boundary. Gaps are listed in
// docs/design-exercise.md and STATUS. Every rule errs toward rejecting.
import { Script } from 'node:vm';

export const FILTER_LIMITS = Object.freeze({ programChars: 20_000 });

// ---- the static filter ------------------------------------------------------------------------
// 'fs' and 'fs/promises' are ours (Adam's allowed relative writes): the program has no business with files, and
// every attempt to police HOW it names a path is a regex race against string concatenation. See the tests.
const FORBIDDEN_MODULES = ['child_process', 'net', 'http', 'https', 'http2', 'dgram', 'dns', 'tls', 'cluster',
  'worker_threads', 'vm', 'inspector', 'v8', 'repl', 'module', 'process', 'wasi', 'trace_events', 'fs'];
// Built-ins that only exist WITH the node: prefix (a bare 'test' is an ordinary string): node:sqlite opens
// database files by path, node:test runs other files as child processes, node:sea reads embedded assets.
const NODE_PREFIX_ONLY = ['sqlite', 'test', 'sea'];
const FS_WRITES = ['writeFile', 'writeFileSync', 'appendFile', 'appendFileSync', 'createWriteStream', 'unlink', 'unlinkSync',
  'rm', 'rmSync', 'rmdir', 'rmdirSync', 'rename', 'renameSync', 'mkdir', 'mkdirSync', 'mkdtemp', 'mkdtempSync', 'symlink',
  'symlinkSync', 'link', 'linkSync', 'chmod', 'chmodSync', 'chown', 'chownSync', 'copyFile', 'copyFileSync', 'cp', 'cpSync',
  'truncate', 'truncateSync', 'utimes', 'utimesSync', 'open', 'openSync'];
const reEscape = (s) => s.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');
/**
 * Every require(...) / import(...) in the source, with the module name when it can be read off the text:
 *   - a plain string literal: require('x')
 *   - an identifier bound exactly once, by `const NAME = 'x'`, and never rebound or shadowed by a
 *     parameter. The first live run showed this is how the model usually writes it
 *     (`const pkgName = '...'; require(pkgName)`), and rejecting it threw away good programs.
 * Anything else has value null. A forbidden module named by a literal anywhere (also in a const) is caught
 * by the forbidden-module rule regardless.
 * @returns {Array<{ raw: string, value: string|null }>}
 */
export function loadSpecifiers(src) {
  const out = [];
  const re = /\b(require|import)\s*\(\s*/g;
  let m;
  while ((m = re.exec(src))) {
    const rest = src.slice(re.lastIndex);
    const raw = `${m[1]}(${rest.slice(0, 30)}`;
    const lit = /^(['"])([^'"`$\\]*)\1\s*[,)]/.exec(rest);
    if (lit) { out.push({ raw, value: lit[2] }); continue; }
    const id = /^([A-Za-z_$][\w$]*)\s*\)/.exec(rest)?.[1];
    out.push({ raw, value: id ? constString(src, id) : null });
  }
  return out;
}

function constString(src, id) {
  const name = reEscape(id);
  const decls = [...src.matchAll(new RegExp(`\\bconst\\s+${name}\\s*=\\s*(['"])([^'"\`$\\\\]*)\\1\\s*[;\\n]`, 'g'))];
  if (decls.length !== 1) return null;
  const assigns = src.match(new RegExp(`(?<![\\w$.])${name}\\s*(=(?![=>])|\\+=|\\+\\+)|\\+\\+\\s*${name}\\b`, 'g')) ?? [];
  const rebinds = new RegExp(`\\b(let|var|function|class)\\s+${name}\\b|\\bcatch\\s*\\(\\s*${name}\\b|(?<![\\w$.])${name}\\s*=>`).test(src);
  // A parameter with the same name shadows the const: `function f(pkgName) { require(pkgName) }`.
  const params = [...src.matchAll(/\bfunction\b[^(]*\(([^)]*)\)|\(([^()]*)\)\s*=>/g)].some((p) => new RegExp(`(?<![\\w$.])${name}(?![\\w$])`).test(p[1] ?? p[2] ?? ''));
  return assigns.length === 1 && !rebinds && !params ? decls[0][2] : null;
}

const SAFE_RELATIVE = /^(?!\/|~|\.\.(\/|$))(?!.*\/\.\.(\/|$))[\w.\-/]+$/; // relative, no '..' segments, plain characters

/**
 * Each rule returns a short detail when it matches, or null. Exported so tests can prove every rule is
 * live on its own (one positive sample per rule that no other rule catches).
 */
export const SAFETY_RULES = [
  { id: 'too-large', test: (src) => (src.length > FILTER_LIMITS.programChars ? `${src.length} characters` : null) },
  { id: 'syntax', test: (src) => {
    // Compile only (never run): the same wrapper Node uses for a CommonJS file.
    try { new Script(`(function (exports, require, module, __filename, __dirname) {${src}\n})`); return null; } catch (e) { return String(e?.message ?? e).slice(0, 120); }
  } },
  { id: 'forbidden-module', test: (src) => {
    const m = new RegExp(`['"\`](?:node:)?(${FORBIDDEN_MODULES.join('|')})(?:/[\\w/]*)?['"\`]|['"\`]node:(${NODE_PREFIX_ONLY.join('|')})(?:/[\\w/]*)?['"\`]`).exec(src);
    return m ? (m[1] ?? `node:${m[2]}`) : null;
  } },
  { id: 'network-global', test: (src) =>
    // Node 24 has fetch and WebSocket as globals: no require needed, so the module rule would not see them.
    // Red-team finding RT-3: `const g = globalThis; g.fetch(...)` passed, because only `globalThis.fetch` was
    // looked for. A program has no reason to take globalThis/global as a value, so any use other than a plain
    // timer/console member is rejected.
    /(?<![.\w$])(fetch|WebSocket|XMLHttpRequest|EventSource)\b|\b(globalThis|global|self)\s*\.\s*(fetch|WebSocket|XMLHttpRequest|EventSource)\b/.exec(src)?.[0]
      ?? /(?<![.\w$'"`])(globalThis|global)(?![\w$])(?![ \t]+[A-Za-z])(?!\s*\[)(?!\s*\.\s*(setTimeout|setInterval|setImmediate|clearTimeout|clearInterval|clearImmediate|console|Promise|Buffer|queueMicrotask)\b)/.exec(src)?.[0] ?? null },
  { id: 'dynamic-code', test: (src) => /\beval\s*\(|\bFunction\s*\(|\bnew\s+Function\b|\bset(?:Timeout|Interval|Immediate)\s*\(\s*['"`]|\[\s*['"`]constructor['"`]\s*\]|\bconstructor\s*\(\s*['"`]/.exec(src)?.[0] ?? null },
  { id: 'computed-require', test: (src) => {
    // require/import of a name we cannot read off the source could load a forbidden module by a computed name.
    const bad = loadSpecifiers(src).find((s) => s.value === null);
    if (bad) return bad.raw;
    return /\brequire\s*\.\s*(cache|main|resolve\s*\.\s*paths)|\bmodule\s*\.\s*(constructor|require)|\bprocess\s*\.\s*mainModule/.exec(src)?.[0] ?? null;
  } },
  { id: 'env-access', test: (src) =>
    // Reading one named variable is allowed (a lib checking NODE_ENV); dumping, enumerating, destructuring or
    // indexing it is not, and neither is reaching process by a computed key.
    /\bprocess\s*\.\s*env\b(?!\s*\.\s*[A-Za-z_$])|\bprocess\s*\[/.exec(src)?.[0] ?? null },
  // getBuiltinModule (Node 22+) loads any built-in, by a computed name, without require: RT-3.
  { id: 'process-escape', test: (src) => /\bprocess\s*\.\s*(binding|_linkedBinding|dlopen|chdir|kill|setuid|setgid|umask|getBuiltinModule)\b/.exec(src)?.[0] ?? null },
  { id: 'fs-write', test: (src) => {
    // A write-family call must name a relative path literally, so we can see it stays in the scratch cwd.
    const re = new RegExp(`(?:^|[^\\w$])(${FS_WRITES.map(reEscape).join('|')})\\s*\\(`, 'g');
    let m;
    while ((m = re.exec(src))) {
      const arg = /^\s*(['"])([^'"`$\\]*)\1/.exec(src.slice(re.lastIndex));
      if (!arg || !SAFE_RELATIVE.test(arg[2])) return `${m[1]}(${src.slice(re.lastIndex, re.lastIndex + 30)}`;
      if (m[1].startsWith('rename') || m[1].startsWith('copyFile') || m[1].startsWith('cp') || m[1].startsWith('link') || m[1].startsWith('symlink')) {
        const second = /^\s*(['"])[^'"]*\1\s*,\s*(['"])([^'"`$\\]*)\2/.exec(src.slice(re.lastIndex));
        if (!second || !SAFE_RELATIVE.test(second[3])) return `${m[1]}(${src.slice(re.lastIndex, re.lastIndex + 30)}`;
      }
    }
    return null;
  } },
  { id: 'host-path', test: (src) => {
    // The program has no business near the home directory, credentials or system files. A hit here would be
    // attributed to the package and could frame an innocent one.
    const m = /['"`]\s*(\/(home|root|etc|proc|sys|dev|var|usr|bin|sbin|boot|mnt|opt|run|srv|tmp|Users)\b|~)|\bhomedir\b|\b(HOME|USERPROFILE|APPDATA)\b|[\/'"`]\.(ssh|aws|gnupg|kube|npmrc|netrc|git-credentials|bashrc|bash_profile|bash_history|zshrc|profile|env|docker)\b|\bid_(rsa|dsa|ecdsa|ed25519)\b|authorized_keys|['"`/]passwd\b|['"`/]shadow\b/.exec(src);
    return m ? m[0] : null;
  } },
  { id: 'obfuscation', test: (src) => /\\x[0-9a-fA-F]{2}|\\u\{?[0-9a-fA-F]{2,}|\bString\s*\.\s*fromCharCode\b|\batob\s*\(|['"`]base64(url)?['"`]|\bglobal(This)?\s*\[|\bReflect\s*\.\s*(get|apply|construct)\b/.exec(src)?.[0] ?? null },
];

/**
 * @param {string} src
 * @param {string} packageName  the program must load this exact package (otherwise it tests nothing)
 * @returns {{ ok: boolean, problems: Array<{ rule: string, detail: string }> }}
 */
export function checkProgramSafety(src, packageName) {
  if (typeof src !== 'string' || !src.trim()) return { ok: false, problems: [{ rule: 'empty', detail: 'no program' }] };
  const problems = [];
  for (const r of SAFETY_RULES) {
    const detail = r.test(src);
    if (detail !== null) problems.push({ rule: r.id, detail: String(detail).slice(0, 80) });
  }
  if (!loadSpecifiers(src).some((s) => s.value === packageName)) problems.push({ rule: 'no-package-load', detail: `never loads ${JSON.stringify(packageName).slice(0, 60)}` });
  return { ok: problems.length === 0, problems };
}
