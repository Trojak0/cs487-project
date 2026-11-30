// Stage 7 (Compare): hold a package to its own story.
//
// Claims (stage 3) are what the package SAYS it does: "fetches rates from api.example.com", "works offline",
// "no install scripts". Evidence (stage 6) is what it DID, from the install run and the exercise runs. This
// stage lines the two up and reports three things:
//   explained     notable behavior a 'does' claim covers           (the package told us; fine)
//   unexplained   notable behavior nothing covers                  (the interesting list)
//   contradicted  a 'does-not' claim broken by observed behavior   (it said it doesn't, and it did)
// plus findings (rules over those lists) and notes (what this comparison could not check).
//
// Claims and traces are hostile text. Every string taken from either goes through printable() before it lands in
// a summary, a note or the rendering.
//
// This file grows over several commits; this part is step 1, behavior extraction.
import { basename } from 'node:path';
import { printable } from '../metadata/metadata.js';
import { DOWNLOADERS } from '../verdict/verdict.js';

// ---- constants ---------------------------------------------------------------------------------
const LOOPBACK = /^(127\.|::1$|::ffff:127\.)/;
const SEND_KINDS = new Set(['connect', 'sendto', 'sendmsg', 'sendmmsg']);
const WRITE_OPS = new Set(['write', 'rename', 'delete', 'mkdir', 'symlink', 'link', 'chmod', 'chown']);
const SHELLS = new Set(['sh', 'bash', 'dash', 'zsh']);
// Where a write means changing the machine itself rather than producing output. Needs a precise hint.
const SYSTEM_WRITE_CATEGORIES = new Set(['runtime', 'system-config', 'unknown']);
// Pseudo-files every shell and Node writes to (`id > /dev/null` in the hostile fixture). Not the machine.
const PSEUDO_WRITES = /^\/dev\/(null|zero|full|tty|stdin|stdout|stderr|ptmx|u?random)$|^\/dev\/(fd|pts)\/|^\/proc\/(self|thread-self)\//;

const safeText = (value, max = 200) => printable(value ?? '', max);
const programOf = (p) => basename(p.exe ?? p.argv?.[0] ?? '');

// ---- 1. behavior extraction ----------------------------------------------------------------------
// Which origins are the package's doing (origin vocabulary: src/trace/types.js).
//   install run:  install scripts only, any 'lifecycle:*' including 'lifecycle:unknown'. 'npm' is npm's own baseline.
//   exercise run: every origin except 'npm': 'exercise:<package>' and 'exercise:unknown' both count.
// A missing label counts too: it must never make evidence disappear (design principle 4, fail loud).
function attributable(run, origin) {
  if (typeof origin !== 'string') return true;
  return run === 'install' ? origin.startsWith('lifecycle') : origin !== 'npm';
}

// Risk decides what a claim may excuse (matching comes in a later step):
//   forbidden  credentials, persistence: no claim excuses these
//   high       needs a claim whose hints name it (an unnamed host, a downloader, a system write)
//   low        any claim of the category, even a vague one
function fileBehavior(f) {
  const tags = f.tags ?? [];
  if (tags.length) return { risk: 'forbidden' }; // a stat of ~/.ssh is a probe, so tags count for every op
  if (f.op === 'stat') return null;               // existence checks (/, /tmp) are path resolution noise
  const write = WRITE_OPS.has(f.op);
  if (write && PSEUDO_WRITES.test(f.path)) return null;
  if (write && SYSTEM_WRITE_CATEGORIES.has(f.category)) return { risk: 'high' };
  if (f.category === 'other') return { risk: 'low' };
  // runtime, system-config, lookup, package and scratch reads are what any Node program does on start;
  // writes into the package's own folder or the scratch area are expected (hello-pkg leaves a marker file).
  return null;
}

function listenPort(n) {
  const m = /:(\d+)\]?$/.exec(n.address ?? '');
  return m ? Number(m[1]) : null;
}

function networkBehavior(n) {
  const ip = n.family === 'AF_INET' || n.family === 'AF_INET6';
  if (SEND_KINDS.has(n.kind) && ip && n.address && !LOOPBACK.test(n.address)) {
    // Port 53 is the resolver. Talking to it is what any name lookup does, so it is low risk in itself; the
    // names asked for are separate DNS behaviors and are judged on their own.
    const resolver = n.port === 53;
    return { risk: resolver ? 'low' : 'high', resolver, port: n.port, address: n.address.replace(/^::ffff:/, '') };
  }
  if (n.kind === 'listen' && !/127\.0\.0\.|\[::1\]/.test(n.address ?? '')) {
    return { risk: 'high', resolver: false, port: listenPort(n), address: null, listen: true };
  }
  return null; // unix sockets, socket() calls, loopback
}

function processBehavior(p) {
  const name = programOf(p);
  if (!p.exe && !p.argv) return null; // forked but never exec'd: nothing new ran
  if (name === 'node') return null;   // the package's own JavaScript; what it does shows up as files/network
  if (SHELLS.has(name) && p.argv?.[1] === '-c') return null; // the `sh -c` wrapper; the programs it runs are listed
  return { risk: DOWNLOADERS.has(name) ? 'high' : 'low', program: name };
}

function fileSummary(f) {
  const to = f.to ? ` -> ${f.to}` : '';
  const tags = f.tags?.length ? ` [${f.tags.join(', ')}]` : '';
  const result = f.ok ? '' : ` (blocked ${f.errno ?? ''})`.replace(' )', ')');
  const times = f.count > 1 ? ` x${f.count}` : '';
  return safeText(`${f.op} ${f.path}${to}${tags}${result}${times}`);
}

function netSummary(n, b) {
  if (b.listen) return safeText(`listen ${n.address ?? '?'}`);
  const result = n.ok ? '' : ` (failed${n.errno ? ` ${n.errno}` : ''})`;
  const role = b.resolver ? ' (DNS resolver)' : '';
  return safeText(`${n.kind} ${n.address}${n.port ? `:${n.port}` : ''}${n.protocol ? `/${n.protocol}` : ''}${role}${result}`);
}

const dnsSummary = (d) => safeText(`dns ${d.qtype ?? '?'} ${d.name}${d.ok ? '' : ' (failed)'}${d.truncated ? ' (name cut off)' : ''}`);
const procSummary = (p) => safeText(`exec ${p.argv ? p.argv.join(' ') : p.exe}`, 160);

/**
 * Pull the notable, package-attributable behavior out of each Evidence record.
 * @param {import('../trace/types.js').Evidence[]} evidenceList
 * @returns {Array<{ ref: import('./types.js').BehaviorRef, category: string, risk: string, [k: string]: any }>}
 *   ref is the public BehaviorRef; the other fields are what matching needs.
 */
export function extractBehaviors(evidenceList) {
  const out = [];
  for (const ev of evidenceList ?? []) {
    if (!ev) continue;
    const run = ev.source === 'exercise' ? 'exercise' : 'install';
    const mine = (x) => attributable(run, x.origin);
    const ref = (type, entry, summary) => ({ run, type, origin: safeText(entry.origin ?? '(none)'), summary, entry });

    for (const f of (ev.files ?? []).filter(mine)) {
      const b = fileBehavior(f);
      if (b) out.push({ ...b, category: 'filesystem', tags: f.tags ?? [], write: WRITE_OPS.has(f.op), paths: [f.path, f.to].filter(Boolean), ref: ref('file', f, fileSummary(f)) });
    }
    for (const n of (ev.network ?? []).filter(mine)) {
      const b = networkBehavior(n);
      if (b) out.push({ ...b, category: 'network', ref: ref('network', n, netSummary(n, b)) });
    }
    for (const d of (ev.dns ?? []).filter(mine)) {
      // Every name is an unknown host until a claim names it. DNS names carry data in tunneling attacks.
      out.push({ risk: 'high', category: 'network', host: String(d.name ?? '').toLowerCase().replace(/\.$/, ''), ref: ref('dns', d, dnsSummary(d)) });
    }
    for (const p of (ev.processes ?? []).filter(mine)) {
      const b = processBehavior(p);
      if (b) out.push({ ...b, category: 'process', ref: ref('process', p, procSummary(p)) });
    }
  }
  return out;
}
