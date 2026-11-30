// Stage 3, step 3: the static claims extractor. No LLM, deterministic, offline.
//
// Three sources, matching the three `basis` values:
//   declared   - package.json: which install scripts it declares (or that it declares none).
//   documented - README phrases that promise ABSENCE ("works offline", "no network", "no install scripts").
//                These are the sharp claims for stage 7: a package that says "no network" and then connects
//                is caught even when the connection alone would only be MEDIUM.
//   inferred   - regexes over the code shown in the bundle: which capability modules it loads and which
//                literal hosts, paths, programs and env vars it names.
//
// Regexes over code are a heuristic. They find what is written plainly and miss what is computed
// (require(['ht','tp'].join('')), eval, a minified bundle). That is fine for this stage: claims are the
// package's story, and the sandbox trace (stage 6) is what actually counts. A missed inference here only
// means stage 7 calls observed behavior "undeclared" instead of "documented", which is the safe direction.
//
// Every string taken from the package is escaped (escapeText) before it goes into a statement.
import { escapeText, fileLabel } from './text.js';

const INSTALL_EVENTS = ['preinstall', 'install', 'postinstall'];

/** module name in require('x') / import ... from 'x' / import('x'), with an optional node: prefix */
const modRe = (names) => new RegExp(
  String.raw`(?:require\s*\(\s*|from\s+|import\s*\(\s*|import\s+)['"\x60](?:node:)?(${names})(?:/[^'"\x60]*)?['"\x60]`, 'g');

const NET_MODULES = modRe('https?|http2|net|tls|dgram|dns|axios|node-fetch|got|request|undici|ws|socket\\.io-client|superagent|needle');
const NET_GLOBALS = /\b(fetch|XMLHttpRequest|WebSocket|EventSource)\s*\(/g;
const PROC_MODULES = modRe('child_process|execa|cross-spawn|shelljs');
const PROC_CALLS = /\b(exec|execSync|execFile|execFileSync|spawn|spawnSync|fork)\s*\(\s*(?:['"\x60]([^'"\x60]{1,200})['"\x60])?/g;
const FS_MODULES = modRe('fs|fs/promises|fs-extra|graceful-fs');
const FS_WRITES = /\b(writeFileSync|writeFile|appendFileSync|appendFile|createWriteStream|renameSync|rename|unlinkSync|unlink|rmSync|rm|rmdirSync|mkdirSync|mkdir|copyFileSync|copyFile|chmodSync|chmod|symlinkSync|symlink)\s*\(/g;
const FS_READS = /\b(readFileSync|readFile|readdirSync|readdir|createReadStream|existsSync|statSync|accessSync)\s*\(/g;
const HOMEDIR = /\b(os\.homedir|homedir)\s*\(\s*\)|process\.env\.HOME\b|['"\x60]~\//g;
const ENV_LITERAL = /process\.env(?:\.([A-Za-z_][A-Za-z0-9_]*)|\[\s*['"\x60]([A-Za-z_][A-Za-z0-9_]*)['"\x60]\s*\])/g;
const ENV_WHOLE = /process\.env(?![.[\w])|Object\.(keys|entries|values)\s*\(\s*process\.env\s*\)|JSON\.stringify\s*\(\s*process\.env\b/g;
const OS_RECON = /\bos\.(hostname|userInfo|networkInterfaces|platform|arch|type|release)\s*\(/g;

const URL_RE = /\b(?:https?|wss?|ftp):\/\/([A-Za-z0-9.-]+|\[[0-9a-fA-F:]+\])(?::(\d{1,5}))?/g;
const IPV4_RE = /['"\x60]((?:\d{1,3}\.){3}\d{1,3})['"\x60]/g;
const HOST_KEY = /\b(?:host|hostname)\s*:\s*['"\x60]([A-Za-z0-9.-]+\.[A-Za-z]{2,}|(?:\d{1,3}\.){3}\d{1,3})['"\x60]/g;
const DNS_CALL = /\b(?:lookup|resolve\w*)\s*\(\s*['"\x60]([A-Za-z0-9.-]+\.[A-Za-z]{2,})['"\x60]/g;
const PORT_KEY = /\bport\s*:\s*(\d{1,5})\b/g;
// Literal absolute or home paths in string literals: '/etc/passwd', '~/.ssh/id_rsa'
const PATH_LITERAL = /['"\x60]((?:~|\/(?:etc|root|home|tmp|var|usr|proc|dev|Users))\/[^'"\x60\s]{0,200})['"\x60]/g;
// path.join(home, '.ssh', 'id_rsa') / join(os.homedir(), '.aws', 'credentials') -> ~/.ssh/id_rsa
const HOME_JOIN = /\bjoin\s*\(\s*(?:home\w*|os\.homedir\s*\(\s*\)|homedir\s*\(\s*\)|process\.env\.HOME)\s*,\s*((?:['"\x60][^'"\x60]{1,80}['"\x60]\s*,?\s*)+)\)/gi;

// README promises of absence, and what they promise. Each becomes a 'does-not' statement, basis 'documented'.
const ABSENCE = [
  { re: /\b(works|working|runs|usable|use it)\s+(completely\s+|fully\s+|100%\s+)?offline\b|\boffline[- ]first\b/i, category: 'network', when: 'runtime', text: 'documented as working offline' },
  { re: /\bno\s+(network|internet)\s+(access|calls?|requests?|connections?|activity|usage)?\b|\b(never|does\s+not|doesn'?t|won'?t)\s+(make\s+(any\s+)?)?(network|http)\s+(calls?|requests?)\b|\bnever\s+(phones?|calls?)\s+home\b|\bno\s+telemetry\b/i, category: 'network', when: 'runtime', text: 'documented as making no network calls' },
  { re: /\bno\s+(install|postinstall|preinstall|lifecycle)\s+scripts?\b/i, category: 'process', when: 'install', text: 'documented as having no install scripts' },
  { re: /\bpure\s+(javascript|js)\b|\bno\s+native\s+(code|modules?|dependencies|addons?|bindings)\b/i, category: 'process', when: 'install', text: 'documented as pure JavaScript (no native build at install)' },
  { re: /\b(no|never|does\s+not|doesn'?t)\s+(spawn|run|execute|start)s?\s+(any\s+)?(child\s+)?(processes|process|commands|shell)\b/i, category: 'process', when: 'runtime', text: 'documented as not spawning processes' },
  { re: /\b(no|never|does\s+not|doesn'?t)\s+(write|touch|modify)s?\s+(to\s+)?(the\s+|any\s+)?(disk|files?|file\s*system)\b|\bno\s+(file\s*system|fs)\s+access\b/i, category: 'filesystem', when: 'runtime', text: 'documented as not writing files' },
  { re: /\b(no|never|does\s+not|doesn'?t)\s+(read|access)s?\s+(the\s+|any\s+)?environment(\s+variables)?\b/i, category: 'environment', when: 'runtime', text: 'documented as not reading environment variables' },
];
// Not a behavior category, but worth knowing: compared against package.json below, and noted.
const NO_DEPS = /\b(zero|no)[- ]dependenc(y|ies)\b|\bdependency[- ]free\b/i;

const uniq = (xs) => [...new Set(xs)];
const cap = (xs, n = 20) => uniq(xs).slice(0, n);

/** First line of `text` matching `re`, escaped, as a short quote. */
function quoteFor(text, re) {
  const r = new RegExp(re.source, re.flags.replace('g', ''));
  const line = text.split('\n').find((l) => r.test(l));
  return line ? escapeText(line, 160) : undefined;
}

const has = (text, re) => new RegExp(re.source, re.flags.replace('g', '')).test(text);
const all = (text, re, group = 1) => [...text.matchAll(re)].map((m) => m[group]).filter(Boolean);

// Characters after which a "/" starts a regex literal rather than dividing. After an identifier, a number,
// ")" or "]" it is division. Words like `return` are handled below.
const REGEX_PRECEDERS = new Set([...'(,=:[!&|?{};+-*%<>~^']);
const REGEX_KEYWORDS = /(?:^|[^\w$])(?:return|typeof|case|in|of|delete|void|throw|new|else|do)$/;

/**
 * Remove comments, and ONLY comments: a small scanner that knows where strings, template literals and
 * regex literals are, so a "/*" inside one of them does not start a comment. Red-team finding (hole 1): the
 * old regex stripper let `const a = "/*"; require('https')...; const b = "*\/";` erase the code in between,
 * and the static extractor is the layer that must survive a fooled model.
 *
 * Fail direction: when the scanner is unsure (a division taken for a regex, an unterminated quote), it
 * leaves text in rather than taking it out. Extra text can only add a statement ("uses http"), never hide one.
 * Quotes end at a line break so an unterminated one cannot swallow the rest of the file.
 */
export function stripComments(code) {
  let out = '';
  let i = 0;
  const n = code.length;
  while (i < n) {
    const c = code[i];
    const d = code[i + 1];
    if (c === '/' && d === '/') { while (i < n && code[i] !== '\n') i++; continue; }
    if (c === '/' && d === '*') {
      const end = code.indexOf('*/', i + 2);
      out += ' ';
      i = end === -1 ? n : end + 2;
      continue;
    }
    if (c === '"' || c === "'" || c === '`') {
      let j = i + 1;
      while (j < n) {
        if (code[j] === '\\') { j += 2; continue; }
        if (code[j] === c) { j++; break; }
        if (c !== '`' && code[j] === '\n') break;
        j++;
      }
      out += code.slice(i, j);
      i = j;
      continue;
    }
    if (c === '/') {
      const before = out.trimEnd();
      const prev = before[before.length - 1];
      if (prev === undefined || REGEX_PRECEDERS.has(prev) || REGEX_KEYWORDS.test(before)) {
        let j = i + 1;
        let inClass = false;
        let closed = false;
        while (j < n && code[j] !== '\n') {
          if (code[j] === '\\') { j += 2; continue; }
          if (code[j] === '[') inClass = true;
          else if (code[j] === ']') inClass = false;
          else if (code[j] === '/' && !inClass) { j++; closed = true; break; }
          j++;
        }
        if (closed) { out += code.slice(i, j); i = j; continue; }
      }
    }
    out += c;
    i++;
  }
  return out;
}

/**
 * Hosts, ports, paths, programs and env vars named in one code file.
 * @param {string} code  comments already stripped
 */
function codeHints(code) {
  const hosts = [...all(code, URL_RE), ...all(code, IPV4_RE), ...all(code, HOST_KEY), ...all(code, DNS_CALL)];
  const ports = [...all(code, URL_RE, 2), ...all(code, PORT_KEY)].map(Number).filter((p) => p > 0 && p < 65536);
  const paths = [...all(code, PATH_LITERAL)];
  for (const m of code.matchAll(HOME_JOIN)) {
    const parts = [...m[1].matchAll(/['"\x60]([^'"\x60]{1,80})['"\x60]/g)].map((p) => p[1]);
    paths.push(`~/${parts.join('/')}`);
  }
  const programs = [];
  for (const m of code.matchAll(PROC_CALLS)) if (m[2]) programs.push(m[2].trim().split(/\s+/)[0]);
  const envVars = [...code.matchAll(ENV_LITERAL)].map((m) => m[1] ?? m[2]);
  return {
    hosts: cap(hosts.map((h) => escapeText(h.toLowerCase(), 120))),
    ports: cap(ports),
    paths: cap(paths.map((p) => escapeText(p, 200))),
    programs: cap(programs.map((p) => escapeText(p, 80))),
    envVars: cap(envVars.map((v) => escapeText(v, 80))),
  };
}

/** Keep only the non-empty hint lists, so a statement's hints say only what is known. */
function pick(hints, keys) {
  const out = {};
  for (const k of keys) if (hints[k]?.length) out[k] = hints[k];
  return out;
}

/** The install scripts package.json declares, as a LifecycleScripts object (strings verbatim, or null). */
export function lifecycleOf(manifest) {
  const s = manifest && typeof manifest.scripts === 'object' && manifest.scripts ? manifest.scripts : {};
  return Object.fromEntries(INSTALL_EVENTS.map((e) => [e, typeof s[e] === 'string' ? s[e] : null]));
}

/**
 * Declared facts from package.json. These are deterministic and override anything a model says about them.
 * @param {import('../install/types.js').LifecycleScripts} lifecycle
 * @returns {Omit<import('./types.js').ClaimStatement, 'id'>[]}
 */
export function declaredStatements(lifecycle) {
  const out = [];
  for (const ev of INSTALL_EVENTS) {
    const script = lifecycle[ev];
    if (!script) continue;
    const program = script.trim().split(/\s+/)[0];
    out.push({
      category: 'process', polarity: 'does', when: 'install',
      text: escapeText(`declares a ${ev} script: ${script}`),
      hints: program ? { programs: [escapeText(program, 80)] } : {},
      source: { file: 'package.json', quote: escapeText(`"${ev}": ${JSON.stringify(script)}`, 160) },
      basis: 'declared',
    });
  }
  if (!out.length) {
    out.push({
      category: 'process', polarity: 'does-not', when: 'install',
      text: 'declares no install scripts (preinstall, install, postinstall)',
      hints: {}, source: { file: 'package.json' }, basis: 'declared',
    });
  }
  return out;
}

/**
 * Inferred (code) and documented (README) statements from the bundle.
 * @param {{ path: string, role: string, text: string }[]} files
 * @param {Object} manifest
 * @returns {{ statements: Omit<import('./types.js').ClaimStatement, 'id'>[], notes: string[] }}
 */
export function staticStatements(files, manifest = {}) {
  const statements = [];
  const notes = [];
  for (const f of files) {
    if (f.role === 'readme') {
      const said = new Set();
      for (const a of ABSENCE) {
        // "works offline: no network calls" is one promise, not two; keep the first phrasing per category.
        if (!has(f.text, a.re) || said.has(`${a.category}|${a.when}`)) continue;
        said.add(`${a.category}|${a.when}`);
        statements.push({ category: a.category, polarity: 'does-not', when: a.when, text: a.text, hints: {},
          source: { file: f.label ?? fileLabel(f.path), quote: quoteFor(f.text, a.re) }, basis: 'documented' });
      }
      if (NO_DEPS.test(f.text)) {
        const deps = Object.keys(manifest.dependencies ?? {}).length;
        notes.push(escapeText(`${f.path} claims zero dependencies; package.json lists ${deps}${deps ? ' (contradiction)' : ''}`, 300));
      }
      continue;
    }
    if (!/\.(c|m)?js$|\.sh$/i.test(f.path)) continue; // package.json and other docs: not code
    const code = stripComments(f.text);
    const when = f.role.startsWith('install-script') ? 'install' : 'runtime';
    const hints = codeHints(code);
    const push = (category, text, keys, re) => statements.push({ category, polarity: 'does', when,
      text: escapeText(text), hints: pick(hints, keys), source: { file: f.label ?? fileLabel(f.path), quote: quoteFor(code, re) }, basis: 'inferred' });

    const netMods = uniq(all(code, NET_MODULES));
    const netGlobals = uniq(all(code, NET_GLOBALS));
    if (netMods.length || netGlobals.length || (f.path.endsWith('.sh') && /\b(curl|wget|nc)\b/.test(code))) {
      const what = [...netMods.map((m) => `'${m}'`), ...netGlobals.map((g) => `${g}()`)].join(', ') || 'curl/wget';
      push('network', `code uses network APIs (${what})`, ['hosts', 'ports'], netMods.length ? NET_MODULES : netGlobals.length ? NET_GLOBALS : /\b(curl|wget|nc)\b/);
    }
    const procMods = uniq(all(code, PROC_MODULES));
    const procCalls = uniq(all(code, PROC_CALLS));
    if (procMods.length && procCalls.length || f.path.endsWith('.sh')) {
      push('process', `code runs other programs (${procCalls.join(', ') || 'shell script'})`, ['programs'], procCalls.length ? PROC_CALLS : /\S/);
    }
    const fsMods = uniq(all(code, FS_MODULES));
    const writes = uniq(all(code, FS_WRITES));
    const reads = uniq(all(code, FS_READS));
    const homeUse = has(code, HOMEDIR);
    if ((fsMods.length && (writes.length || reads.length)) || hints.paths.length || homeUse) {
      const parts = [];
      if (writes.length) parts.push(`writes/changes files (${writes.slice(0, 6).join(', ')})`);
      if (reads.length) parts.push(`reads files (${reads.slice(0, 6).join(', ')})`);
      if (homeUse) parts.push("uses the user's home directory");
      push('filesystem', `code ${parts.join('; ') || 'names file paths'}`, ['paths'],
        writes.length ? FS_WRITES : reads.length ? FS_READS : homeUse ? HOMEDIR : PATH_LITERAL);
    }
    const whole = has(code, ENV_WHOLE);
    const recon = uniq(all(code, OS_RECON));
    if (hints.envVars.length || whole || recon.length) {
      const parts = [];
      if (hints.envVars.length) parts.push(`reads env vars (${hints.envVars.slice(0, 6).join(', ')})`);
      if (whole) parts.push('reads the whole environment');
      if (recon.length) parts.push(`reads system info (os.${recon.join(', os.')})`);
      push('environment', `code ${parts.join('; ')}`, ['envVars'], hints.envVars.length ? ENV_LITERAL : whole ? ENV_WHOLE : OS_RECON);
    }
  }
  return { statements, notes };
}
