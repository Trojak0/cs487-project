// Stage 2: static checks on a package's manifest and name. Nothing here runs package code; it reads one
// parsed package.json. Contract: src/metadata/types.js (MetadataReport). Design and the reasoning behind every
// severity: docs/design-metadata.md.
//
// Severity tiers mean the same thing as in the rules judge (src/verdict/verdict.js), and they are kept honest:
// metadata only shows what a package COULD do or what it looks like, never what it did. So metadata alone
// reaches HIGH only when the manifest itself is the attack (a `bin` named `git` hijacks every script that runs
// git) or when two weak signals add up to the classic attack shape (a lookalike name AND an install script).
// Everything else is MEDIUM or below and is there to be weighed by the Jev judge alongside the trace.
//
// Every string in the report that came from the package is escaped (`printable`): names, script text,
// dependency specs. The manifest is attacker-written, and a report is something a person reads in a terminal.
import { findTyposquat } from './typosquat.js';
import { POPULAR } from './popular.js';

const SEVERITY_RANK = { HIGH: 0, MEDIUM: 1, LOW: 2, INFO: 3 };
const MAX_TEXT = 200;

/**
 * Package text as safe, single-line, printable ASCII. Control characters become \xNN and anything outside ASCII
 * becomes \u{...}, so a Cyrillic lookalike letter is VISIBLE as such instead of passing for Latin, and terminal
 * escape sequences or right-to-left overrides cannot reach the reader. Long text is cut (with a marker).
 * @param {unknown} s
 * @param {number} [max]
 */
export function printable(s, max = MAX_TEXT) {
  let out = '';
  let count = 0;
  for (const ch of String(s)) {
    if (count++ >= max) { out += '...[truncated]'; break; }
    const cp = ch.codePointAt(0);
    if (cp >= 0x20 && cp <= 0x7e) out += ch;
    else if (cp < 0x100) out += `\\x${cp.toString(16).padStart(2, '0')}`;
    else out += `\\u{${cp.toString(16)}}`;
  }
  return out;
}

const isObj = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const nonEmptyString = (v) => typeof v === 'string' && v.trim().length > 0;

// The scripts npm runs when someone installs this package as a dependency. These are what real attacks use
// (event-stream's flatmap-stream payload aside, most npm malware fires from preinstall or postinstall).
const INSTALL_EVENTS = ['preinstall', 'install', 'postinstall'];
// Hooks that run on `npm install` of a git dependency or inside the package's own checkout, not on a registry
// install. Worth a note; TASTER's sandboxed install of a registry tarball does not run them.
const OTHER_HOOKS = ['preprepare', 'prepare', 'postprepare', 'prepublish'];

// What makes a script's TEXT suspicious. Each one is a way to pull in or hide code that is not in the tarball,
// which is the point of most install-time malware: download a second stage, or decode an obfuscated one.
// Honest install scripts (`node install.js`, `node-gyp rebuild`, `husky install`) match none of them.
const SCRIPT_INDICATORS = [
  ['downloads with curl/wget', /\b(curl|wget)\b/i],
  ['inline node code (node -e/-p)', /\bnode(?:\.exe)?\s+(?:-e|--eval|-p|--print)\b/i],
  ['base64', /base64/i],
  ['eval', /\beval\b/],
  ['fetches a URL', /\bhttps?:\/\//i],
  // A single pipe only, and the program name must end there: `prebuild-install || node-gyp rebuild` (the most
  // common honest install script there is) is an OR, not a pipe, and node-gyp is not node.
  ['pipes into a shell or node', /(?<!\|)\|(?!\|)\s*(?:sh|bash|zsh|dash|node)(?:\s|$)/],
  ['PowerShell download', /\b(?:powershell|pwsh|invoke-webrequest|iwr|invoke-expression|iex)\b/i],
];

// Commands people (and npm scripts) run by name. npm puts every dependency's `bin` into node_modules/.bin and
// PREPENDS that directory to PATH while running scripts, so a dependency with a bin called `git` or `node`
// replaces the real one inside every `npm run` and every other package's install script. There is no honest
// reason for an arbitrary package to claim these names, so this is HIGH from the manifest alone.
const SYSTEM_COMMANDS = new Set([
  'ls', 'cp', 'mv', 'rm', 'cat', 'ln', 'mkdir', 'rmdir', 'touch', 'chmod', 'chown', 'echo', 'printf', 'test',
  'sh', 'bash', 'zsh', 'dash', 'fish', 'env', 'sudo', 'su', 'doas', 'login', 'passwd', 'id', 'whoami', 'which',
  'node', 'npm', 'npx', 'yarn', 'pnpm', 'corepack', 'git', 'ssh', 'scp', 'sftp', 'curl', 'wget', 'nc', 'ncat',
  'python', 'python3', 'pip', 'pip3', 'ruby', 'perl', 'gcc', 'cc', 'make', 'tar', 'gzip', 'unzip', 'zip',
  'find', 'grep', 'sed', 'awk', 'xargs', 'head', 'tail', 'sort', 'ps', 'kill', 'top', 'uname', 'hostname',
  'ifconfig', 'ip', 'ping', 'mount', 'crontab', 'systemctl', 'service', 'apt', 'apt-get', 'dpkg', 'brew',
  'docker', 'kubectl', 'openssl', 'gpg', 'vi', 'vim', 'nano', 'less', 'more', 'open', 'xdg-open', 'code',
]);
// The real owners of some of those names. Exempt only on an exact package name: `npm` ships `npm` and `npx`.
const BIN_OWNERS = {
  npm: ['npm', 'npx'], yarn: ['yarn', 'yarnpkg'], pnpm: ['pnpm', 'pnpx'], corepack: ['corepack', 'yarn', 'pnpm', 'npm', 'npx', 'yarnpkg', 'pnpx'],
  node: ['node'], npx: ['npx'], open: ['open'],
};

// A typical package declares well under 20 runtime dependencies. Lists in the hundreds are the shape of
// registry spam (the 2024 tea.xyz "reward farming" packages depended on hundreds of each other) and of
// dependency-bomb packages; either way it is a huge install-time attack surface. LOW: big frameworks exist.
const MANY_DEPENDENCIES = 100;

// Dependency groups. devDependencies are NOT installed when someone depends on this package, only when this
// manifest is the project being installed (what `taster check` does), so their findings are one tier lower.
const DEP_GROUPS = ['dependencies', 'optionalDependencies', 'peerDependencies', 'devDependencies'];
const CONSUMER_GROUPS = ['dependencies', 'optionalDependencies', 'peerDependencies'];

/**
 * Where a dependency spec points, when it is not the registry. Registry versions are immutable and scanned;
 * a git ref, URL or local path is whatever the far end serves at install time (the 2025 "PhantomRaven"
 * campaign hid its payload in http URL dependencies that no registry scanner ever saw).
 * @returns {'git'|'url'|'file'|'github-shorthand'|null}
 */
function nonRegistrySpec(spec) {
  if (/^(?:git\+|git:|github:|gitlab:|bitbucket:|gist:)/i.test(spec)) return 'git';
  if (/^https?:/i.test(spec)) return 'url';
  if (/^(?:file:|link:)/i.test(spec)) return 'file';
  if (/^\.{0,2}\//.test(spec)) return 'file'; // a bare path, which npm treats as file:
  if (/^[\w.-]+\/[\w.-]+(?:#.*)?$/.test(spec)) return 'github-shorthand'; // user/repo; semver ranges never contain '/'
  return null;
}

/** `npm:other@1.0.0` -> `other`; `npm:@scope/x@^2` -> `@scope/x`. */
function aliasTarget(spec) {
  const body = spec.slice(4);
  const at = body.indexOf('@', body.startsWith('@') ? 1 : 0);
  return at < 0 ? body : body.slice(0, at);
}

// npm's naming rule for new packages (validate-npm-package-name): lowercase, URL-safe, 214 characters at most.
const VALID_NAME = /^(?:@[a-z0-9~-][a-z0-9._~-]*\/)?[a-z0-9~-][a-z0-9._~-]*$/;
const POPULAR_SET = new Set(POPULAR);

/**
 * @param {unknown} manifest  a parsed package.json (InstallResult.manifest). Hostile; any shape is accepted.
 * @param {{ hasBindingGyp?: boolean }} [opts]
 *   hasBindingGyp: the package directory contains binding.gyp. npm then runs `node-gyp rebuild` as an implicit
 *   install script even though package.json declares none, so a caller that can see the files should say so.
 * @returns {import('./types.js').MetadataReport}
 */
export function checkMetadata(manifest, opts = {}) {
  const m = isObj(manifest) ? manifest : {};
  const findings = [];
  const add = (rule, severity, summary, evidence) => findings.push({ rule, severity, origin: 'metadata', summary, evidence });

  const rawName = typeof m.name === 'string' ? m.name : '';
  const name = printable(rawName);
  const version = typeof m.version === 'string' ? printable(m.version, 64) : '';
  const scripts = isObj(m.scripts) ? m.scripts : {};
  const scriptText = (ev) => (typeof scripts[ev] === 'string' ? scripts[ev] : null);

  // --- install scripts ---
  // npm's rule: with a binding.gyp and neither install nor preinstall declared, it runs `node-gyp rebuild` as
  // the install script. That is real code running at install, so it counts.
  const declared = INSTALL_EVENTS.filter((ev) => scriptText(ev) !== null);
  const implicitGyp = opts.hasBindingGyp === true && !declared.includes('install') && !declared.includes('preinstall');
  const installScripts = INSTALL_EVENTS.filter((ev) => declared.includes(ev) || (implicitGyp && ev === 'install'));
  const hasInstallScript = installScripts.length > 0;
  for (const ev of INSTALL_EVENTS.filter((e) => installScripts.includes(e))) {
    const text = scriptText(ev) ?? 'node-gyp rebuild';
    // INFO: install scripts are common and mostly honest (esbuild, sharp, husky). The dynamic stages see what the
    // script DOES; declaring one is only "this package will run code on your machine at install".
    add('INSTALL_SCRIPT_DECLARED', 'INFO', `${ev} script: ${printable(text, 80)}`,
      { event: ev, script: printable(text), ...(scriptText(ev) === null ? { implicit: 'binding.gyp' } : {}) });
  }
  for (const ev of OTHER_HOOKS) {
    const text = scriptText(ev);
    if (text === null) continue;
    add('LIFECYCLE_HOOK_DECLARED', 'INFO', `${ev} script (runs for git installs and local checkouts, not registry installs): ${printable(text, 60)}`,
      { event: ev, script: printable(text) });
  }
  // MEDIUM: the script text itself reaches outside the package or decodes something. Not HIGH, because honest
  // packages do download prebuilt binaries in postinstall (older puppeteer, some native modules); the trace of
  // the actual run decides.
  for (const ev of [...INSTALL_EVENTS, 'prepare']) {
    const text = scriptText(ev);
    if (text === null) continue;
    const hits = SCRIPT_INDICATORS.filter(([, re]) => re.test(text)).map(([label]) => label);
    if (hits.length) {
      add('INSTALL_SCRIPT_SUSPICIOUS', 'MEDIUM', `${ev} script ${hits.join(', ')}: ${printable(text, 80)}`,
        { event: ev, indicators: hits, script: printable(text) });
    }
  }

  // --- the name ---
  const scoped = rawName.startsWith('@');
  const squat = findTyposquat(rawName);
  if (squat) {
    // MEDIUM alone: a lookalike name is how a squat gets installed, but honest packages land near popular names
    // by accident. HIGH with an install script: that is the whole attack (crossenv, 2017: lookalike name plus a
    // postinstall that sent npm tokens away), and it fires before anyone can notice the wrong name.
    const severity = hasInstallScript ? 'HIGH' : 'MEDIUM';
    add('TYPOSQUAT', severity,
      `name "${name}" imitates popular package "${squat.target}" (${squat.technique}${hasInstallScript ? ', and declares an install script' : ''})`,
      { name, closest: squat.target, technique: squat.technique, distance: squat.distance, withInstallScript: hasInstallScript });
  }
  if (!rawName) {
    add('INVALID_NAME', 'LOW', 'manifest has no name', { name: null });
  } else if ((rawName.length > 214 || !VALID_NAME.test(rawName)) && !POPULAR_SET.has(rawName)) {
    // LOW: the registry refuses this name today, so the package did not come from a normal publish (tarball,
    // git, very old package). Odd rather than dangerous; uppercase or exotic letters also feed the homoglyph check.
    add('INVALID_NAME', 'LOW', `name "${name}" is not a valid npm package name`, { name });
  }

  // --- bin entries that shadow system commands ---
  const binNames = isObj(m.bin) ? Object.keys(m.bin)
    : typeof m.bin === 'string' && rawName ? [rawName.slice(rawName.indexOf('/') + 1)] : [];
  for (const bin of binNames) {
    // npm links a bin by its last path segment (npm-normalize-package-bin), so `../../git` is still `git`.
    const base = bin.split(/[\\/]/).pop().toLowerCase().replace(/\.(?:exe|cmd|bat|ps1)$/, '');
    if (!SYSTEM_COMMANDS.has(base)) continue;
    if (Object.hasOwn(BIN_OWNERS, rawName) && BIN_OWNERS[rawName].includes(base)) continue; // hasOwn: name may be '__proto__'
    add('BIN_SHADOWS_SYSTEM_COMMAND', 'HIGH',
      `bin "${printable(bin, 40)}" would replace the system command "${base}" for every npm script run in a project that installs it`,
      { bin: printable(bin), command: base, target: printable(isObj(m.bin) ? m.bin[bin] : m.bin) });
  }

  // --- provenance fields ---
  const hasRepository = nonEmptyString(m.repository) || (isObj(m.repository) && nonEmptyString(m.repository.url));
  const hasAuthor = nonEmptyString(m.author) || (isObj(m.author) && nonEmptyString(m.author.name))
    || (Array.isArray(m.contributors) && m.contributors.length > 0) || (Array.isArray(m.maintainers) && m.maintainers.length > 0);
  const hasLicense = nonEmptyString(m.license) || (isObj(m.license) && nonEmptyString(m.license.type))
    || (Array.isArray(m.licenses) && m.licenses.length > 0);
  // LOW: no repository means nobody can compare the tarball with a public source, and much throwaway malware
  // omits it. But plenty of honest packages (and every private project) omit it too.
  if (!hasRepository) add('NO_REPOSITORY', 'LOW', 'no repository field: the published code cannot be compared with a public source', {});
  // INFO: author and license are often missing from honest small packages; they are features for Jev, not alarms.
  if (!hasAuthor) add('NO_AUTHOR', 'INFO', 'no author, contributors or maintainers listed', {});
  if (!hasLicense) add('NO_LICENSE', 'INFO', 'no license field', {});

  // --- dependencies ---
  const consumerDeps = new Set();
  for (const group of DEP_GROUPS) {
    const deps = isObj(m[group]) ? m[group] : {};
    const offRegistry = [];
    const masquerade = [];
    for (const [dep, spec] of Object.entries(deps)) {
      if (CONSUMER_GROUPS.includes(group)) consumerDeps.add(dep);
      if (typeof spec !== 'string') continue;
      const kind = nonRegistrySpec(spec.trim());
      if (kind) offRegistry.push({ name: printable(dep, 80), spec: printable(spec), kind });
      // An alias that installs a DIFFERENT package under a popular name: the lockfile and `require('lodash')`
      // say lodash, the code is someone else's. Plain aliases (`string-width-cjs: npm:string-width@4`) are a
      // normal compatibility trick and are not reported.
      if (/^npm:/i.test(spec) && POPULAR_SET.has(dep) && aliasTarget(spec) !== dep) {
        masquerade.push({ name: printable(dep, 80), spec: printable(spec), installs: printable(aliasTarget(spec), 80) });
      }
    }
    const consumer = CONSUMER_GROUPS.includes(group);
    if (offRegistry.length) {
      const shown = offRegistry.slice(0, 3).map((d) => `${d.name} -> ${d.spec}`).join(', ');
      // MEDIUM: code that bypasses the registry (see nonRegistrySpec). LOW for devDependencies, which only
      // install when this manifest is the project itself.
      add('DEPENDENCY_NOT_FROM_REGISTRY', consumer ? 'MEDIUM' : 'LOW',
        `${offRegistry.length} ${group} not from the registry: ${shown}${offRegistry.length > 3 ? ', ...' : ''}`,
        { group, deps: offRegistry.slice(0, 20), count: offRegistry.length });
    }
    if (masquerade.length) {
      add('DEPENDENCY_ALIAS_MASQUERADE', consumer ? 'MEDIUM' : 'LOW',
        `${group} alias a popular name to another package: ${masquerade.slice(0, 3).map((d) => `${d.name} -> ${d.installs}`).join(', ')}`,
        { group, deps: masquerade.slice(0, 20), count: masquerade.length });
    }
  }
  const dependencyCount = consumerDeps.size;
  if (dependencyCount > MANY_DEPENDENCIES) {
    add('MANY_DEPENDENCIES', 'LOW', `${dependencyCount} runtime dependencies (more than ${MANY_DEPENDENCIES})`, { count: dependencyCount, threshold: MANY_DEPENDENCIES });
  }

  // --- version shape ---
  const ver = /^v?(\d+)\.(\d+)\.(\d+)/.exec(typeof m.version === 'string' ? m.version : '');
  if (ver && ver[1] === '0' && ver[2] === '0' && hasInstallScript) {
    // LOW: a brand-new, throwaway-looking version that still runs code at install is the usual shape of a
    // malicious first publish. Plenty of honest experiments look the same, hence only LOW.
    add('EARLY_VERSION_WITH_INSTALL_SCRIPT', 'LOW', `version ${version} is a 0.0.x release that runs an install script`, { version, installScripts: [...installScripts] });
  }
  if (ver && Number(ver[1]) >= 99 && !(Number(ver[1]) >= 1990 && Number(ver[1]) <= 2100)) {
    // LOW: dependency confusion (Birsan, 2021) publishes a public copy of an internal name with a huge version
    // (99.99.99, 9000.0.0) so it wins version resolution. Calendar versions (2024.1.0) are excluded.
    add('IMPLAUSIBLE_VERSION', 'LOW', `version ${version} has a very high major number (a dependency-confusion pattern)`, { version });
  }

  findings.sort((a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity]);

  /** @type {import('./types.js').MetadataReport} */
  const report = {
    package: { name, version },
    findings,
    signals: {
      hasInstallScript,
      installScripts,
      hasRepository,
      hasAuthor,
      hasLicense,
      typosquatOf: squat ? squat.target : null,
      nameDistance: squat ? squat.distance : null,
      dependencyCount,
      scoped,
    },
  };
  return report;
}

