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
// This file grows over several commits: behavior extraction, then (this part) matching claims to behavior.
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
const CATEGORIES = new Set(['network', 'filesystem', 'process', 'environment']);
// Which run a statement speaks about: an install-time claim is about the install scripts, import and runtime ones about the exercise run.
const RUNS_FOR_WHEN = { install: ['install'], import: ['exercise'], runtime: ['exercise'] };
const PSEUDO_WRITES = /^\/dev\/(null|zero|full|tty|stdin|stdout|stderr|ptmx|u?random)$|^\/dev\/(fd|pts)\/|^\/proc\/(self|thread-self)\//;

const safeText = (value, max = 200) => printable(value ?? '', max);
const list = (items, n = 3) => (items.length > n ? `${items.slice(0, n).join(', ')}, +${items.length - n} more` : items.join(', '));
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

// ---- 2. claims: validate hints, decide which run each statement speaks about ---------------------------
const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/;
const isIp = (h) => IPV4.test(h) || h.includes(':');

/** Clean one host hint. Returns null when it is too broad to mean anything ("com", "*", ""). */
function cleanHost(raw) {
  if (typeof raw !== 'string') return null;
  let h = raw.trim().toLowerCase().replace(/^[a-z][a-z0-9+.-]*:\/\//, '').replace(/[/?#].*$/, '');
  if (h.startsWith('[')) h = h.replace(/^\[([^\]]*)\].*$/, '$1');      // [::1]:443
  else if (!isIp(h) || IPV4.test(h.replace(/:\d+$/, ''))) h = h.replace(/:\d+$/, '');
  h = h.replace(/^\*\./, '').replace(/\.$/, '').replace(/^::ffff:/, '');
  if (!h || /[*\s]/.test(h)) return null;
  // A single label ("com", "io") would suffix-match half the internet. Real hosts have a dot.
  if (!isIp(h) && !h.includes('.') && h !== 'localhost') return null;
  return h;
}

const BROAD_PATHS = new Set(['/', '~', '~/', '.', './']);

/**
 * Turn a path hint into a matcher. `~` expands to any home directory (/root, /home/<user>, the sandbox's
 * <scratch>/home, or opts.home); `*` matches within one path segment, `**` across segments; a hint without
 * wildcards matches the path and everything under it. A relative hint ("cache/") can only be matched as a
 * suffix, so it may explain low-risk behavior only: it cannot name a system file.
 */
function pathMatcher(raw, home) {
  if (typeof raw !== 'string') return null;
  const hint = raw.trim().replace(/\/+$/, '') || raw.trim();
  if (!hint || BROAD_PATHS.has(hint) || /^[~.]?\/?\*/.test(hint) || /^\/\*/.test(hint)) return null;
  // Each wildcard becomes a regex repetition; many of them in a row backtrack exponentially on a long path
  // (a hostile claim could stall the stage). Real path hints need one or two.
  if (hint.length > 200 || (hint.match(/\*+|\?/g) ?? []).length > 3) return null;
  const glob = (s) => s.split(/(\*\*|\*|\?)/).map((part) => (part === '**' ? '.*' : part === '*' ? '[^/]*' : part === '?' ? '[^/]' : part.replace(/[.+^${}()|[\]\\]/g, '\\$&'))).join('');
  const tail = /[*?]/.test(hint) ? '$' : '(?:/.*)?$';
  if (hint.startsWith('~/')) {
    const homes = ['/root', '/home/[^/]+', '.*/home', ...(home ? [glob(home)] : [])];
    return { anchored: true, re: new RegExp(`^(?:${homes.join('|')})${glob(hint.slice(1))}${tail}`) };
  }
  if (hint.startsWith('/')) return { anchored: true, re: new RegExp(`^${glob(hint)}${tail}`) };
  return { anchored: false, re: new RegExp(`(?:^|/)${glob(hint.replace(/^\.\//, ''))}${tail}`) };
}

/**
 * @returns {Array<Object>} statements ready for matching. Invalid ones are skipped with a note.
 */
function prepareStatements(claims, notes, home) {
  const out = [];
  const raw = Array.isArray(claims?.statements) ? claims.statements : [];
  raw.forEach((s, i) => {
    const id = safeText(s?.id ?? `#${i}`, 40);
    if (!s || !CATEGORIES.has(s.category) || (s.polarity !== 'does' && s.polarity !== 'does-not')) {
      notes.push(`Statement ${id} was skipped: it does not have a valid category and polarity.`);
      return;
    }
    // Object.hasOwn: `when` is hostile text, and 'constructor' or '__proto__' must not resolve to a prototype member.
    let runs = typeof s.when === 'string' && Object.hasOwn(RUNS_FOR_WHEN, s.when) ? RUNS_FOR_WHEN[s.when] : null;
    if (!runs) {
      runs = ['install', 'exercise'];
      notes.push(`Statement ${id} does not say when it applies (when: ${safeText(s.when, 20)}), so it was checked against both runs.`);
    }
    const hints = s.hints && typeof s.hints === 'object' ? s.hints : {};
    const arr = (k) => (Array.isArray(hints[k]) ? hints[k] : []);
    const when = Object.hasOwn(RUNS_FOR_WHEN, s.when ?? '') ? s.when : 'unspecified';
    const st = { id, category: s.category, polarity: s.polarity, when, runs: new Set(runs), text: safeText(s.text, 120), basis: s.basis };

    // Only the hints that belong to the statement's own category count (a 'process' claim's host hint is noise).
    let given = 0;
    let kept = 0;
    const drop = (what, v) => notes.push(`Statement ${id}: ${what} hint "${safeText(v, 60)}" was ignored as too broad or malformed.`);
    if (s.category === 'network') {
      st.hosts = [];
      for (const h of arr('hosts')) { given++; const c = cleanHost(h); if (c) st.hosts.push(c); else drop('host', h); }
      st.ports = [];
      for (const p of arr('ports')) { given++; if (Number.isInteger(p) && p > 0 && p < 65536) st.ports.push(p); else drop('port', p); }
      kept = st.hosts.length + st.ports.length;
    } else if (s.category === 'filesystem') {
      st.paths = [];
      for (const p of arr('paths')) { given++; const m = pathMatcher(p, home); if (m) st.paths.push(m); else drop('path', p); }
      kept = st.paths.length;
    } else if (s.category === 'process') {
      st.programs = [];
      for (const p of arr('programs')) { given++; const b = typeof p === 'string' ? basename(p.trim()) : ''; if (b) st.programs.push(b); else drop('program', p); }
      kept = st.programs.length;
    }
    // hinted: the claim names specific things. A claim whose hints were ALL thrown out is not hinted, but for a
    // 'does-not' claim that must not widen "does not read ~/x" into "does not touch the filesystem" (next step).
    st.hinted = kept > 0;
    st.hintsDiscarded = given > 0 && kept === 0;
    out.push(st);
  });
  return out;
}

// ---- 3. matching ---------------------------------------------------------------------------------------------
const hostMatches = (hint, host) => (isIp(hint) ? hint === host : host === hint || host.endsWith(`.${hint}`));

/**
 * Do this statement's hints name this behavior?
 * @returns {false|'anchored'|'relative'}  'relative' only for a relative path hint (see pathMatcher)
 *
 * A connection to an IP is named only by an IP hint (or, for a ports-only claim, by its port). A host NAME
 * hint never covers a raw-IP connection: strace sees the DNS question, not the answer, so "it looked up
 * api.example.com and then connected to 192.0.2.1:443" cannot tell an honest client from one that looks up a
 * decoy name and then calls home. Inside today's sandbox the lookup fails anyway, so an honest client never
 * gets as far as connecting. The egress proxy would give us the hostname per connection and close this.
 */
export function hintsName(st, b, ctx) {
  if (st.category === 'network') {
    if (b.ref.type === 'dns') return st.hosts.some((h) => hostMatches(h, b.host)) && 'anchored';
    if (b.listen) return st.ports.includes(b.port) && 'anchored';
    // Naming a host implies resolving it, so the resolver connection is part of the claim. Only for 'does':
    // a "does not contact tracker.example" claim is not broken by looking up some other name.
    if (b.resolver) return ctx.forExplain && st.hosts.some((h) => !isIp(h)) && 'anchored';
    const portOk = st.ports.length ? st.ports.includes(b.port) : true;
    if (st.hosts.some((h) => isIp(h) && h === b.address)) return portOk && 'anchored';
    if (!st.hosts.length) return st.ports.length > 0 && portOk && 'anchored'; // ports-only claim
    return false;
  }
  if (st.category === 'filesystem') {
    let best = false;
    for (const m of st.paths) {
      if (b.paths.some((p) => m.re.test(p))) {
        if (m.anchored) return 'anchored';
        best = 'relative';
      }
    }
    return best;
  }
  if (st.category === 'process') return st.programs.includes(b.program) && 'anchored';
  return false;
}

/**
 * May this statement excuse this behavior? Three rules carry the security weight:
 *  1. A VAGUE claim (no hints) excuses only low-risk behavior. "Makes network requests" must not turn every
 *     connection to an unnamed host into "declared", and "reads files" must not whitelist a credential read.
 *     Otherwise the cheapest evasion is a one-line README sentence.
 *  2. Credential and persistence access is NEVER excused, not even by a claim that names the exact path.
 *     An honest "uploads your SSH key" is still theft; the claim changes nothing about the harm.
 *  3. RT-1: an 'inferred' statement never excuses anything. It is the extractor's own reading of the code, not
 *     the package telling us anything. When it could excuse, a README that called a beacon "dead code" still
 *     got the beacon "explained", because the model honestly described the code. Only the package's own words
 *     (declared, documented) are an alibi; an alibi has to come from the suspect, not from the detective.
 */
export function explains(st, b) {
  if (st.polarity !== 'does' || st.category !== b.category || !st.runs.has(b.ref.run)) return false;
  if (b.risk === 'forbidden') return false; // rule 2
  if (st.basis === 'inferred') return false; // rule 3 (RT-1)
  if (!st.hinted) return b.risk === 'low'; // rule 1
  const named = hintsName(st, b, { forExplain: true });
  if (!named) return false;
  return named === 'anchored' || b.risk === 'low';
}

/**
 * Credit each behavior to the statement that explains it, or leave it unexplained.
 * @param {import('../claims/types.js').Claims} claims  an object (a missing one is compareClaims' business)
 * @param {ReturnType<typeof extractBehaviors>} behaviors
 * @param {{ home?: string }} [opts]
 */
export function matchClaims(claims, behaviors, opts = {}) {
  const notes = [];
  const statements = prepareStatements(claims, notes, opts.home);
  if (!statements.length) notes.push('The package makes no behavior statements, so every notable behavior is undeclared.');
  for (const st of statements.filter((s) => s.category === 'environment')) {
    notes.push(`Statement ${st.id} (${st.polarity} environment: "${st.text}") cannot be checked: reading an environment variable is not a syscall, so strace never sees it. It is never counted as contradicted or observed.`);
  }

  // Hinted claims are tried before vague ones, so a behavior is credited to the most specific claim.
  const byPrecision = [...statements].sort((a, b) => Number(b.hinted) - Number(a.hinted));
  const explained = [];
  const unexplained = [];
  const explainedIds = new Set();
  const inferredHits = new Map(); // statement id -> behaviors an inferred statement matches but may not excuse
  for (const b of behaviors) {
    const st = byPrecision.find((s) => explains(s, b));
    if (st) {
      explained.push({ statementId: st.id, behavior: b.ref });
      explainedIds.add(st.id);
      continue;
    }
    unexplained.push(b);
    for (const s of statements.filter((x) => x.basis === 'inferred')) {
      if (!explains({ ...s, basis: 'documented' }, b)) continue; // it would have, were it the package's own words
      inferredHits.set(s.id, [...(inferredHits.get(s.id) ?? []), b]);
    }
  }
  for (const [id, bs] of inferredHits) {
    notes.push(`Statement ${id} was inferred from the code, not stated by the package, so it cannot explain behavior (RT-1). It matches ${bs.length} behavior${bs.length > 1 ? 's' : ''} left unexplained: ${list(bs.map((b) => b.ref.summary), 2)}.`);
  }

  const unobserved = statements.filter((s) => s.polarity === 'does' && s.category !== 'environment' && !explainedIds.has(s.id)).map((s) => s.id);
  return { statements, explained, unexplained, unobserved, notes };
}
