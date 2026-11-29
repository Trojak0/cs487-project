// Stage 8b (Jev): turn everything the pipeline produced about one package into a FIXED, ordered vector
// of numbers that the learned model reads.
//
// Why a fixed list instead of "whatever is in the Evidence": the model's weights are a list of numbers
// that line up with FEATURE_NAMES position by position. If a feature were added, removed or reordered
// silently, every weight after it would multiply the wrong thing and nothing would crash. So the list is
// written out once, versioned (FEATURE_VERSION), and weights.json records the names it was trained on;
// loadWeights() refuses weights whose names do not match (fail loud).
//
// Value conventions, so each weight reads in plain words:
//   flags  0 or 1                         ("has an install script")
//   counts log1p(n) = ln(1 + n)           (0 -> 0, 1 -> 0.69, 10 -> 2.4, 100 -> 4.6): the first few events
//                                          matter, the 400th read of the same thing barely does, and one
//                                          noisy package cannot push the score to infinity.
//
// Missing stages are VISIBLE, not zero-filled silently (CLAUDE.md principle 4, fail loud). If the exercise
// run did not happen, `missing_exercise` is 1 and every exercise_* feature is 0. Without the indicator the
// model could not tell "the exercise run saw nothing" from "there was no exercise run", and those mean very
// different things for a package that only attacks on require().
//
// Only activity by the package counts: install-run events whose origin is an install script
// ('lifecycle:...', dependencies and 'lifecycle:unknown' included), exercise-run events whose origin is the
// test program ('exercise', 'exercise:<pid>'). npm's own behavior is baseline, exactly as in the rules judge.
import { basename } from 'node:path';

export const FEATURE_VERSION = 'jev-features-v1';

// The same tool lists the rules judge uses (src/verdict/verdict.js). Copied, not imported, because the
// rules module does not export them and Jev must not change the rules module; the test suite checks that
// the two agree on the hostile fixture.
const DOWNLOADERS = new Set(['curl', 'wget', 'nc', 'ncat', 'netcat', 'socat', 'tftp', 'ftp', 'scp', 'sftp', 'base64']);
const RECON = new Set(['id', 'whoami', 'uname', 'hostname', 'env', 'printenv', 'ifconfig', 'ip', 'ps', 'who']);
// Native builds are the most common legitimate reason for an install script to spawn many processes.
// Giving the model this count lets it learn "lots of processes, all compilers" is ordinary.
const COMPILERS = new Set(['cc', 'gcc', 'g++', 'c++', 'clang', 'clang++', 'make', 'cmake', 'ninja', 'node-gyp', 'python', 'python3', 'ld', 'as', 'ar']);
const SHELLS = new Set(['sh', 'bash', 'dash', 'zsh']);
const LOOPBACK = /^(127\.|::1$|::ffff:127\.)/;
const SEND_KINDS = new Set(['connect', 'sendto', 'sendmsg', 'sendmmsg']);
const WRITE_OPS = new Set(['write', 'rename', 'delete', 'mkdir', 'symlink', 'link', 'chmod', 'chown']);
const WEB_PORTS = new Set([80, 443, 53, 8080]);
// Executing a program out of a temp directory is the shape of a dropper. Programs inside node_modules are
// the package tree itself (the sandbox's install dir lives under /tmp too, and esbuild's postinstall runs
// its own binary from there), so they are excluded. An earlier version also matched any hidden directory
// and fired on node itself (~/.nvm/...) in every real run: caught on the fixture rows, fixed here.
const TEMP_EXE = /^(\/tmp|\/var\/tmp|\/dev\/shm)\//;
const isTempExe = (exe) => Boolean(exe) && TEMP_EXE.test(exe) && !exe.includes('/node_modules/');

const RUN_FEATURES = [
  ['procs', 'processes started by the package (log1p)'],
  ['cred_attempts', 'distinct credential paths touched, blocked attempts included (log1p)'],
  ['cred_non_npmrc', 'credential paths other than ~/.npmrc, which npm itself reads when a script runs npm (log1p)'],
  ['persistence_writes', 'distinct startup/persistence paths written (log1p)'],
  ['net_connects', 'outbound non-loopback IP connects/sends (log1p)'],
  ['net_nonweb_ports', 'outbound connects to ports other than 80/443/53/8080, e.g. a reverse shell on 4444 (log1p)'],
  ['listen', 'listening sockets opened (log1p)'],
  ['dns_names', 'distinct DNS names queried (log1p)'],
  ['dns_long_labels', 'DNS names with a label of 30+ characters, the shape of data smuggled out in a subdomain (log1p)'],
  ['downloader_procs', 'transfer/decoding tools run: curl, wget, nc, base64... (log1p)'],
  ['recon_procs', 'system-recon tools run: id, whoami, uname... (log1p)'],
  ['compiler_procs', 'compilers and build tools run: cc, make, node-gyp... (log1p)'],
  ['shell_procs', 'shells started beyond the one npm uses to launch each script (log1p)'],
  ['npm_procs', 'npm/npx started by the package (log1p)'],
  ['exec_from_temp', 'programs executed from /tmp, /var/tmp or /dev/shm, outside node_modules (log1p)'],
  ['writes_outside', 'distinct untagged paths changed outside the package and scratch areas (log1p)'],
  ['failed_execs', 'execs that failed, from trace stats (log1p)'],
  ['unknown_origin', 'events from an install script whose package could not be identified (log1p)'],
  ['unparsed_lines', 'trace lines the parser could not read: the evidence may be incomplete (log1p)'],
];

/** @type {[string, string][]} name, meaning. The ORDER here is the model's input order. */
const FEATURES = [
  ['missing_install', 'no install-run Evidence was given (1 = missing)'],
  ['missing_exercise', 'no exercise-run Evidence was given (1 = missing)'],
  ['missing_rules', 'no rules Verdict was given (1 = missing)'],
  ['missing_metadata', 'no MetadataReport was given (1 = missing)'],
  ['missing_claims', 'no Claims were given (1 = missing)'],
  ['missing_compare', 'no Comparison was given (1 = missing)'],
  ...RUN_FEATURES.map(([n, d]) => [`install_${n}`, `install run: ${d}`]),
  ...RUN_FEATURES.map(([n, d]) => [`exercise_${n}`, `exercise run: ${d}`]),
  ['rules_high', 'HIGH findings in the rules verdict (log1p)'],
  ['rules_medium', 'MEDIUM findings in the rules verdict (log1p)'],
  ['rules_low', 'LOW findings in the rules verdict (log1p)'],
  ['rules_exfil_pattern', 'the rules saw credentials touched AND something sent out (0/1)'],
  ['meta_typosquat', 'the name looks like a typo of a popular package (0/1)'],
  ['meta_typosquat_closeness', '1/(1+edit distance) to the popular name when it is a typosquat, else 0'],
  ['meta_install_script', 'package.json declares an install-time script (0/1)'],
  ['meta_no_repository', 'no repository field (0/1)'],
  ['meta_no_author', 'no author field (0/1)'],
  ['meta_no_license', 'no license field (0/1)'],
  ['meta_dependencies', 'number of declared dependencies (log1p)'],
  ['meta_high_findings', 'HIGH metadata findings (log1p)'],
  ['claims_injection_signals', 'prompt-injection markers found in the package text (log1p)'],
  ['claims_statements', 'behavior statements the package makes about itself (log1p)'],
  ['claims_absence', '"does-not" statements, e.g. "works offline" (log1p)'],
  ['cmp_contradicted', 'absence claims broken by observed behavior (log1p)'],
  ['cmp_unexplained_network', 'network/DNS behavior no claim explains (log1p)'],
  ['cmp_unexplained_process', 'process behavior no claim explains (log1p)'],
  ['cmp_unexplained_file', 'file behavior no claim explains (log1p)'],
  ['cmp_injection_attempt', 'the comparison raised INJECTION_ATTEMPT (0/1)'],
  ['cmp_high_findings', 'HIGH findings from the comparison (log1p)'],
];

/** Stable, ordered feature names. Index i of a vector is FEATURE_NAMES[i]. */
export const FEATURE_NAMES = Object.freeze(FEATURES.map(([n]) => n));
/** name -> one-line meaning, for the design note and for humans reading an explanation. */
export const FEATURE_DOCS = Object.freeze(Object.fromEntries(FEATURES));

const log1p = (n) => Math.log1p(Math.max(0, n || 0));
const flag = (b) => (b ? 1 : 0);
const toolName = (p) => basename(p.exe ?? p.argv?.[0] ?? '');
const distinct = (xs) => new Set(xs).size;

const ACTOR = {
  install: (o) => typeof o === 'string' && o.startsWith('lifecycle'),
  exercise: (o) => typeof o === 'string' && (o === 'exercise' || o.startsWith('exercise:')),
};

function isNpm(p) {
  const t = toolName(p);
  if (t === 'npm' || t === 'npx') return true;
  return (p.argv ?? []).some((a) => typeof a === 'string' && /(^|\/)np[mx]-cli\.js$/.test(a));
}

/** Features for one run's Evidence. `run` decides whose events count (install scripts or the test program). */
function runFeatures(ev, run) {
  if (ev.source && ev.source !== run) {
    // Passing the exercise Evidence in the install slot would silently zero every feature, because the
    // origins would not match. Refuse instead.
    throw new Error(`extractFeatures: ${run}Evidence has source '${ev.source}', expected '${run}'`);
  }
  const mine = ACTOR[run];
  const procs = (ev.processes ?? []).filter((p) => mine(p.origin));
  const files = (ev.files ?? []).filter((f) => mine(f.origin));
  const net = (ev.network ?? []).filter((n) => mine(n.origin));
  const dns = (ev.dns ?? []).filter((d) => mine(d.origin));
  const tools = procs.map(toolName);

  const cred = files.filter((f) => f.tags?.includes('credentials'));
  const outbound = net.filter((n) => SEND_KINDS.has(n.kind) && (n.family === 'AF_INET' || n.family === 'AF_INET6') && n.address && !LOOPBACK.test(n.address));
  const names = [...new Set(dns.map((d) => String(d.name).toLowerCase()))];
  // npm launches every install script with `sh -c "<script>"`: that first shell per script is not a signal.
  // Shells whose parent is also one of the package's processes are the ones the package itself started.
  const pids = new Set(procs.map((p) => p.pid));
  const shells = procs.filter((p) => SHELLS.has(toolName(p)) && p.ppid !== null && pids.has(p.ppid));
  const unknown = run === 'install'
    ? [...(ev.processes ?? []), ...(ev.files ?? []), ...(ev.network ?? []), ...(ev.dns ?? [])].filter((x) => x.origin === 'lifecycle:unknown').length
    : 0;

  return {
    procs: log1p(procs.length),
    cred_attempts: log1p(distinct(cred.map((f) => f.path))),
    cred_non_npmrc: log1p(distinct(cred.filter((f) => !/(^|\/)\.npmrc$/.test(f.path)).map((f) => f.path))),
    persistence_writes: log1p(distinct(files.filter((f) => f.tags?.includes('persistence')).map((f) => f.path))),
    net_connects: log1p(outbound.length),
    net_nonweb_ports: log1p(outbound.filter((n) => n.port !== null && n.port !== undefined && !WEB_PORTS.has(n.port)).length),
    listen: log1p(net.filter((n) => n.kind === 'listen').length),
    dns_names: log1p(names.length),
    dns_long_labels: log1p(names.filter((n) => n.split('.').some((l) => l.length >= 30)).length),
    downloader_procs: log1p(tools.filter((t) => DOWNLOADERS.has(t)).length),
    recon_procs: log1p(tools.filter((t) => RECON.has(t)).length),
    compiler_procs: log1p(tools.filter((t) => COMPILERS.has(t)).length),
    shell_procs: log1p(shells.length),
    npm_procs: log1p(procs.filter(isNpm).length),
    exec_from_temp: log1p(procs.filter((p) => isTempExe(p.exe)).length),
    writes_outside: log1p(distinct(files.filter((f) => WRITE_OPS.has(f.op) && f.category === 'other' && !f.tags?.length).map((f) => f.path))),
    failed_execs: log1p(ev.stats?.execFailures ?? 0),
    unknown_origin: log1p(unknown),
    unparsed_lines: log1p(ev.stats?.unparsedLines ?? 0),
  };
}

const countSeverity = (findings, sev) => (findings ?? []).filter((f) => f.severity === sev).length;

/**
 * @param {Object} inputs   every field optional; a missing one is flagged by its missing_* feature
 * @param {import('../trace/types.js').Evidence} [inputs.installEvidence]
 * @param {import('../trace/types.js').Evidence} [inputs.exerciseEvidence]
 * @param {import('../metadata/types.js').MetadataReport} [inputs.metadata]
 * @param {import('../claims/types.js').Claims} [inputs.claims]
 * @param {import('../compare/types.js').Comparison} [inputs.comparison]
 * @param {import('../verdict/types.js').Verdict} [inputs.rulesVerdict]
 * @returns {{ names: readonly string[], values: number[], byName: Record<string, number>, missing: string[] }}
 *          `missing` lists the absent stages by input name, for notes.
 */
export function extractFeatures(inputs = {}) {
  const { installEvidence, exerciseEvidence, metadata, claims, comparison, rulesVerdict } = inputs;
  const f = Object.fromEntries(FEATURE_NAMES.map((n) => [n, 0]));
  const missing = [];

  const present = { installEvidence, exerciseEvidence, rulesVerdict, metadata, claims, comparison };
  const flagName = { installEvidence: 'missing_install', exerciseEvidence: 'missing_exercise', rulesVerdict: 'missing_rules', metadata: 'missing_metadata', claims: 'missing_claims', comparison: 'missing_compare' };
  for (const [k, v] of Object.entries(present)) {
    if (v === undefined || v === null) { f[flagName[k]] = 1; missing.push(k); }
  }

  for (const [run, ev] of [['install', installEvidence], ['exercise', exerciseEvidence]]) {
    if (!ev) continue;
    for (const [k, v] of Object.entries(runFeatures(ev, run))) f[`${run}_${k}`] = v;
  }

  if (rulesVerdict) {
    const fs = rulesVerdict.findings ?? [];
    f.rules_high = log1p(countSeverity(fs, 'HIGH'));
    f.rules_medium = log1p(countSeverity(fs, 'MEDIUM'));
    f.rules_low = log1p(countSeverity(fs, 'LOW'));
    f.rules_exfil_pattern = flag(fs.some((x) => x.rule === 'EXFIL_PATTERN'));
  }

  if (metadata) {
    const s = metadata.signals ?? {};
    const squat = Boolean(s.typosquatOf);
    f.meta_typosquat = flag(squat);
    f.meta_typosquat_closeness = squat && Number.isFinite(s.nameDistance) ? 1 / (1 + s.nameDistance) : 0;
    f.meta_install_script = flag(s.hasInstallScript);
    f.meta_no_repository = flag(s.hasRepository === false);
    f.meta_no_author = flag(s.hasAuthor === false);
    f.meta_no_license = flag(s.hasLicense === false);
    f.meta_dependencies = log1p(s.dependencyCount ?? 0);
    f.meta_high_findings = log1p(countSeverity(metadata.findings, 'HIGH'));
  }

  if (claims) {
    const st = claims.statements ?? [];
    f.claims_injection_signals = log1p((claims.injectionSignals ?? []).length);
    f.claims_statements = log1p(st.length);
    f.claims_absence = log1p(st.filter((s) => s.polarity === 'does-not').length);
  }

  if (comparison) {
    const un = comparison.unexplained ?? [];
    f.cmp_contradicted = log1p((comparison.contradicted ?? []).length);
    f.cmp_unexplained_network = log1p(un.filter((b) => b.type === 'network' || b.type === 'dns').length);
    f.cmp_unexplained_process = log1p(un.filter((b) => b.type === 'process').length);
    f.cmp_unexplained_file = log1p(un.filter((b) => b.type === 'file').length);
    f.cmp_injection_attempt = flag((comparison.findings ?? []).some((x) => x.rule === 'INJECTION_ATTEMPT'));
    f.cmp_high_findings = log1p(countSeverity(comparison.findings, 'HIGH'));
  }

  const values = FEATURE_NAMES.map((n) => f[n]);
  for (let i = 0; i < values.length; i++) {
    if (!Number.isFinite(values[i])) throw new Error(`extractFeatures: feature ${FEATURE_NAMES[i]} is not a finite number`);
  }
  return { names: FEATURE_NAMES, values, byName: f, missing };
}

/** Turn a { name: value } object (as stored in a dataset row) back into an ordered vector. Fails loud. */
export function vectorFromNamed(byName) {
  const extra = Object.keys(byName).filter((k) => !FEATURE_NAMES.includes(k));
  const absent = FEATURE_NAMES.filter((n) => !(n in byName));
  if (extra.length || absent.length) {
    throw new Error(`feature names do not match ${FEATURE_VERSION}: missing [${absent.join(', ')}], unknown [${extra.join(', ')}]`);
  }
  return FEATURE_NAMES.map((n) => byName[n]);
}
