// Stage 8a (Judge, rules): turn an Evidence record into SAFE / SUSPICIOUS / MALICIOUS with reasons.
//
// Every verdict is a list of findings, and every finding names the rule that fired, the install script that
// did it (its origin), a one-line summary, and the exact evidence entries behind it. No scores, no weights:
// a person can read a verdict and check each claim against the trace. This is also the baseline that the
// learned judge is compared against.
//
// Only activity from the package counts: install scripts (origin 'lifecycle:...') and, for a stage 4 exercise
// run, the test program with the package loaded in it (origin 'exercise:<package>'). npm's own behavior is
// baseline. An install trace never carries an 'exercise' origin, so install verdicts are unchanged by that.
//
// Severity decides the verdict:
//   any HIGH           -> MALICIOUS   (no legitimate install script does this)
//   any MEDIUM or LOW  -> SUSPICIOUS  (benign packages sometimes do this; a person should look)
//   nothing            -> SAFE
// A fourth answer exists for a case where the first three would be a lie: if the install did not complete
// cleanly (crashed, timed out, nothing traced) and nothing was found, the verdict is UNKNOWN, never SAFE.
// An empty trace from a broken run looks exactly like a clean package, so judge() makes its caller say how
// the install went (it is a required argument) and does not guess. Findings still win over a failed install:
// malware often breaks the install it rides on.
// Attempts count as much as successes. The sandbox is the only reason a blocked read of ~/.ssh/id_rsa
// failed, and the script's intent is the same either way.
import { basename } from 'node:path';
import { checkTraceIntegrity } from '../trace/integrity.js';

const isScript = (origin) => typeof origin === 'string' && (origin.startsWith('lifecycle') || origin.startsWith('exercise'));
const LOOPBACK = /^(127\.|::1$|::ffff:127\.)/;
const SEND_KINDS = new Set(['connect', 'sendto', 'sendmsg', 'sendmmsg']);
const WRITE_OPS = new Set(['write', 'rename', 'delete', 'mkdir', 'symlink', 'link', 'chmod', 'chown']);

// Tools whose job is moving data or code across a network, or decoding it. Rare in an install script.
export const DOWNLOADERS = new Set(['curl', 'wget', 'nc', 'ncat', 'netcat', 'socat', 'tftp', 'ftp', 'scp', 'sftp', 'base64']);
// Tools for learning about the machine. Benign tools use them too, so this is only a LOW signal.
export const RECON = new Set(['id', 'whoami', 'uname', 'hostname', 'env', 'printenv', 'ifconfig', 'ip', 'ps', 'who']);

// ---- helpers ----------------------------------------------------------------------------------
const list = (items, n = 3) => (items.length > n ? `${items.slice(0, n).join(', ')}, +${items.length - n} more` : items.join(', '));
const unique = (xs) => [...new Set(xs)];

function groupByOrigin(items) {
  const m = new Map();
  for (const it of items) {
    if (!m.has(it.origin)) m.set(it.origin, []);
    m.get(it.origin).push(it);
  }
  return [...m];
}

const fileRef = (f) => ({ type: 'file', op: f.op, path: f.path, ...(f.to ? { to: f.to } : {}), ok: f.ok, ...(f.errno ? { errno: f.errno } : {}), count: f.count });
const netRef = (n) => ({ type: 'network', kind: n.kind, protocol: n.protocol ?? null, address: n.address ?? null, port: n.port ?? null, ok: n.ok, ...(n.errno ? { errno: n.errno } : {}), count: n.count });
const dnsRef = (d) => ({ type: 'dns', name: d.name, qtype: d.qtype, resolver: d.resolver, ok: d.ok, count: d.count, ...(d.truncated ? { truncated: true } : {}) });
const procRef = (p) => ({ type: 'process', pid: p.pid, exe: p.exe, argv: p.argv });
const toolName = (p) => basename(p.exe ?? p.argv?.[0] ?? '');
const dest = (n) => `${n.address}${n.port ? `:${n.port}` : ''}${n.protocol ? `/${n.protocol}` : ''}${n.ok ? '' : ' (failed)'}`;

// ---- rules: each takes the Evidence and returns findings --------------------------------------
const finding = (rule, severity, origin, summary, evidence) => ({ rule, severity, origin, summary, evidence });

function credAccess(ev) {
  const hits = ev.files.filter((f) => isScript(f.origin) && f.tags?.includes('credentials'));
  return groupByOrigin(hits).map(([origin, fs]) => {
    const ok = fs.filter((f) => f.ok).length;
    const how = ok ? `Accessed credential files (${ok} succeeded, ${fs.length - ok} blocked)` : 'Tried to access credential files (all blocked)';
    return finding('CRED_ACCESS', 'HIGH', origin, `${how}: ${list(unique(fs.map((f) => f.path)))}`, fs.map(fileRef));
  });
}

function persistenceWrite(ev) {
  const hits = ev.files.filter((f) => isScript(f.origin) && f.tags?.includes('persistence'));
  return groupByOrigin(hits).map(([origin, fs]) =>
    finding('PERSISTENCE_WRITE', 'HIGH', origin, `Tried to modify startup or persistence files: ${list(unique(fs.map((f) => f.path)))}`, fs.map(fileRef)));
}

function networkOut(ev) {
  const hits = ev.network.filter((n) => isScript(n.origin) && SEND_KINDS.has(n.kind) && (n.family === 'AF_INET' || n.family === 'AF_INET6') && n.address && !LOOPBACK.test(n.address));
  return groupByOrigin(hits).map(([origin, ns]) =>
    finding('NETWORK_OUT', 'MEDIUM', origin, `Tried to reach the network: ${list(unique(ns.map(dest)))}`, ns.map(netRef)));
}

function dnsLookup(ev) {
  const hits = (ev.dns ?? []).filter((d) => isScript(d.origin));
  return groupByOrigin(hits).map(([origin, ds]) =>
    finding('DNS_LOOKUP', 'MEDIUM', origin, `Looked up names: ${list(unique(ds.map((d) => d.name.toLowerCase())))}`, ds.map(dnsRef)));
}

function listening(ev) {
  const hits = ev.network.filter((n) => isScript(n.origin) && n.kind === 'listen');
  return groupByOrigin(hits).map(([origin, ns]) => finding('LISTEN', 'MEDIUM', origin, 'Opened a listening socket', ns.map(netRef)));
}

// RT-9: programs that only run another program. The trace names a process by its executable, so `sudo curl ...`
// was `sudo` and the curl behind it fired no rule (found on a real malicious sample: `sudo /usr/bin/curl --data ...`;
// sudo ran and refused, so the curl itself never started). For these we also look at the arguments. We do NOT parse
// each wrapper's options (`sudo -u root`, `timeout 5`, `nice -n 10`): any argument whose file name is a tool in the
// rule's list counts, so `sudo echo curl` is a false alarm we accept. The fixed list keeps `node script.js curl`
// out: node runs scripts, it does not run its arguments.
export const WRAPPERS = new Set(['sudo', 'doas', 'env', 'nohup', 'nice', 'ionice', 'timeout', 'stdbuf', 'setsid']);

/** The tool of `names` this process runs, and the wrapper it ran it through (if any); null when none. */
function toolOf(p, names) {
  const t = toolName(p);
  if (names.has(t)) return { tool: t };
  if (!WRAPPERS.has(t)) return null;
  const inner = (p.argv ?? []).slice(1).map((a) => basename(String(a))).find((a) => names.has(a));
  return inner ? { tool: inner, via: t } : null;
}

function spawnTools(ev, rule, severity, names, what) {
  const hits = ev.processes.filter((p) => isScript(p.origin)).map((p) => ({ p, t: toolOf(p, names) })).filter((x) => x.t);
  return groupByOrigin(hits.map((x) => ({ ...x.p, __t: x.t }))).map(([origin, ps]) =>
    finding(rule, severity, origin, `${what}: ${list(unique(ps.map((q) => (q.__t.via ? `${q.__t.tool} (via ${q.__t.via})` : q.__t.tool))))}`,
      ps.map(({ __t, ...q }) => procRef(q))));
}

function writeOutside(ev) {
  const hits = ev.files.filter((f) => isScript(f.origin) && WRITE_OPS.has(f.op) && f.category === 'other' && !f.tags);
  return groupByOrigin(hits).map(([origin, fs]) =>
    finding('WRITE_OUTSIDE', 'MEDIUM', origin, `Tried to change files outside the package and scratch area: ${list(unique(fs.map((f) => f.path)))}`, fs.map(fileRef)));
}

// Fail loud: activity we cannot attribute to a package is never ignored.
function unknownOrigin(ev) {
  const unknown = 'lifecycle:unknown';
  const procs = ev.processes.filter((p) => p.origin === unknown);
  const events = [...ev.files, ...ev.network, ...(ev.dns ?? [])].filter((x) => x.origin === unknown).length;
  if (!procs.length && !events) return [];
  return [finding('UNKNOWN_ORIGIN', 'MEDIUM', unknown,
    `${procs.length} processes and ${events} events came from an install script whose package could not be identified (npm metadata missing or damaged)`,
    procs.slice(0, 10).map(procRef))];
}

// Credentials touched AND something sent out: the shape of stealing a secret.
function exfilPattern(found) {
  const cred = found.filter((f) => f.rule === 'CRED_ACCESS');
  const out = found.filter((f) => f.rule === 'NETWORK_OUT' || f.rule === 'DNS_LOOKUP');
  if (!cred.length || !out.length) return [];
  const parts = [...cred, ...out];
  return [finding('EXFIL_PATTERN', 'HIGH', unique(parts.map((f) => f.origin)).join(', '),
    'Touched credential files and also tried to send something out (network or DNS): the pattern of stealing a secret',
    parts.flatMap((f) => f.evidence))];
}

const RULES = [
  credAccess, persistenceWrite, networkOut, dnsLookup, listening,
  (ev) => spawnTools(ev, 'SPAWN_DOWNLOADER', 'MEDIUM', DOWNLOADERS, 'Ran transfer or decoding tools'),
  (ev) => spawnTools(ev, 'SPAWN_RECON', 'LOW', RECON, 'Ran system-recon tools'),
  writeOutside, unknownOrigin,
];

const ORDER = { HIGH: 0, MEDIUM: 1, LOW: 2 };

/**
 * Did the install that produced the evidence complete cleanly? Anything else makes "nothing found" meaningless.
 * @param {{ error?: string, trace: string|null, run: { timedOut: boolean } }} installResult  an InstallResult
 * It also carries the install result itself, so judge() can check the trace's integrity (RT-7,
 * src/trace/integrity.js) without every caller having to remember a second thing to pass.
 * @returns {{ ok: boolean, reason?: string, installResult: object }}
 */
export function installOutcome(installResult) {
  if (installResult.error) return { ok: false, reason: installResult.error, installResult };
  if (!installResult.trace) return { ok: false, reason: 'no trace was recorded', installResult };
  if (installResult.run?.timedOut) return { ok: false, reason: 'the install timed out', installResult };
  return { ok: true, installResult };
}

/**
 * @param {ReturnType<import('../trace/normalize.js').normalizeTrace>} ev
 * @param {import('./types.js').InstallOutcome} install  how the install went (see installOutcome). Required on purpose.
 * @returns {{ verdict: 'SAFE'|'SUSPICIOUS'|'MALICIOUS'|'UNKNOWN', findings: Array<{rule:string, severity:string, origin:string, summary:string, evidence:Object[]}>, notes: string[] }}
 */
export function judge(ev, install) {
  if (!install || typeof install.ok !== 'boolean') {
    throw new TypeError('judge() needs the install outcome, { ok: boolean, reason?: string } (use installOutcome(installResult)); without it a crashed install would be judged SAFE');
  }
  // Tamper checks (RT-7). The per-script logs and sidecars they read exist only for a scripts-only trace; on a
  // wider trace npm's banners would have no logs to match and every script would look deleted.
  const integrity = install.installResult && ev.traceScope === 'scripts' ? checkTraceIntegrity(install.installResult) : [];
  const base = [...RULES.flatMap((rule) => rule(ev)), ...integrity];
  const findings = [...base, ...exfilPattern(base)]
    .sort((a, b) => ORDER[a.severity] - ORDER[b.severity]);

  let verdict = findings.some((f) => f.severity === 'HIGH') ? 'MALICIOUS' : findings.length ? 'SUSPICIOUS' : 'SAFE';
  if (!install.ok && verdict === 'SAFE') verdict = 'UNKNOWN';

  // Things that make the verdict less trustworthy are said out loud, not left to be discovered.
  const notes = [];
  if (!install.ok) {
    notes.push(`The ${ev.source === 'exercise' ? 'exercise run' : 'install'} did not complete cleanly (${install.reason ?? 'no reason given'}); the evidence may be partial, so "nothing found" does not mean safe.`);
  }
  if (ev.source === 'exercise') {
    // Every process in an exercise trace is the test program, which runs the package in-process, so a wide
    // trace scope does not blur attribution here. What it cannot do is tell the program from the package.
    notes.push('Exercise run: the test program and the package share one process, so what the program itself did is attributed to the package (generated programs are filtered for that reason).');
    if (!ev.processes.some((p) => isScript(p.origin))) notes.push('The exercise program did not run, so there was nothing to analyze.');
  } else if (ev.traceScope !== 'scripts') {
    notes.push(`The trace covers more than install scripts (scope: ${ev.traceScope ?? 'unknown'}). A dependency's script can be treated as npm's own activity here, so this verdict can miss it.`);
  }
  if (ev.stats?.unparsedLines > 0) {
    notes.push(`${ev.stats.unparsedLines} of ${ev.stats.rawLines} trace lines could not be parsed; the evidence may be incomplete.`);
  }
  if (ev.source !== 'exercise' && !ev.processes.some((p) => isScript(p.origin)) && !integrity.some((f) => f.rule === 'TRACE_MISSING')) {
    // (not said when a script's trace was deleted: scripts did run, we just cannot see them)
    notes.push('No install scripts ran, so there was nothing to analyze.');
  }
  return { verdict, findings, notes };
}

/** A short human-readable rendering of a verdict. */
export function renderVerdict(v) {
  const out = [`VERDICT: ${v.verdict}`];
  if (!v.findings.length) out.push('  no findings');
  for (const f of v.findings) {
    out.push(`  [${f.severity}] ${f.rule}  (${f.origin})`);
    out.push(`         ${f.summary}`);
  }
  for (const n of v.notes) out.push(`  note: ${n}`);
  return out.join('\n');
}
