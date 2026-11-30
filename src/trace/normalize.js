// Stage 6 (Normalize): turn a raw strace log into one structured, comparable Evidence record.
//
// Three ideas do the heavy lifting:
//  1. Process tree. clone/fork results give us who spawned whom. Threads (CLONE_THREAD) are folded
//     into their owning process so a worker thread's file access counts as its process's.
//  2. Origin. Each event is tagged with where it came from: 'npm' (npm's own behavior) or
//     'lifecycle:<script>' (anything started by an install script such as postinstall). We find the
//     boundary by spotting `sh -c "<script text>"` where the text matches a script in package.json.
//     Everything that process spawns inherits the tag. The judge cares about lifecycle events;
//     npm's own noise becomes a baseline.
//  3. Category. Each file path is classified (runtime, system-config, package, scratch, other) so a
//     report can hide the thousands of benign library reads and show what is left.
import { posix as path } from 'node:path';
import { decodeDnsQuery, sendPayloads } from './dns.js';
import { decodeString, fdPath, parseArgv, parseTrace, splitArgs } from './parse.js';

/**
 * runtime        libraries, the node install, /proc, /sys, /dev
 * system-config  well-known benign /etc files (loader cache, DNS config, certificates)
 * lookup         PATH and module-resolution probing (see the second pass in normalizeTrace)
 * package        files inside the installed packages
 * scratch        the sandbox's own working directory
 * other          everything else: this is where interesting behavior lives
 * @typedef {'runtime'|'system-config'|'lookup'|'package'|'scratch'|'other'|'unknown'} FileCategory
 */

// ---- file syscalls ----------------------------------------------------------------------------
// Positions are argument indexes. `dir` = index of the dirfd argument for the *at variants.
const FILE_CALLS = {
  open:       { path: 0, flags: 1, op: 'open' },
  openat:     { dir: 0, path: 1, flags: 2, op: 'open' },
  openat2:    { dir: 0, path: 1, op: 'open' },
  creat:      { path: 0, op: 'write' },
  stat:       { path: 0, op: 'stat' },
  lstat:      { path: 0, op: 'stat' },
  access:     { path: 0, op: 'stat' },
  statfs:     { path: 0, op: 'stat' },
  readlink:   { path: 0, op: 'stat' },
  newfstatat: { dir: 0, path: 1, op: 'stat' },
  statx:      { dir: 0, path: 1, op: 'stat' },
  faccessat:  { dir: 0, path: 1, op: 'stat' },
  faccessat2: { dir: 0, path: 1, op: 'stat' },
  readlinkat: { dir: 0, path: 1, op: 'stat' },
  unlink:     { path: 0, op: 'delete' },
  unlinkat:   { dir: 0, path: 1, op: 'delete' },
  rmdir:      { path: 0, op: 'delete' },
  rename:     { path: 0, to: 1, op: 'rename' },
  renameat:   { dir: 0, path: 1, toDir: 2, to: 3, op: 'rename' },
  renameat2:  { dir: 0, path: 1, toDir: 2, to: 3, op: 'rename' },
  mkdir:      { path: 0, op: 'mkdir' },
  mkdirat:    { dir: 0, path: 1, op: 'mkdir' },
  symlink:    { path: 1, to: 0, toRaw: true, op: 'symlink' },
  symlinkat:  { dir: 1, path: 2, to: 0, toRaw: true, op: 'symlink' },
  link:       { path: 0, to: 1, op: 'link' },
  linkat:     { dir: 0, path: 1, toDir: 2, to: 3, op: 'link' },
  chmod:      { path: 0, op: 'chmod' },
  fchmodat:   { dir: 0, path: 1, op: 'chmod' },
  fchmodat2:  { dir: 0, path: 1, op: 'chmod' },
  chown:      { path: 0, op: 'chown' },
  lchown:     { path: 0, op: 'chown' },
  fchownat:   { dir: 0, path: 1, op: 'chown' },
  truncate:   { path: 0, op: 'write' },
};

const WRITE_FLAGS = /O_WRONLY|O_RDWR|O_TRUNC|O_APPEND|O_CREAT/;
const SPAWN_CALLS = new Set(['clone', 'clone3', 'fork', 'vfork']);
const EXEC_CALLS = new Set(['execve', 'execveat']);
const NET_CALLS = new Set(['socket', 'connect', 'bind', 'listen', 'sendto', 'sendmsg', 'sendmmsg']);
const SEND_CALLS = new Set(['send', 'sendto', 'sendmsg', 'sendmmsg']); // calls whose payload we inspect for DNS queries
const SHELLS = new Set(['sh', 'bash', 'dash', 'zsh']);

// ---- path categories --------------------------------------------------------------------------
const RUNTIME_PREFIXES = ['/usr', '/lib', '/lib64', '/bin', '/sbin', '/proc', '/sys', '/dev'];
const SYSTEM_CONFIG = [
  '/etc/ld.so.cache', '/etc/ld.so.preload', '/etc/nsswitch.conf', '/etc/resolv.conf', '/etc/hosts',
  '/etc/host.conf', '/etc/gai.conf', '/etc/localtime', '/etc/ssl', '/etc/ca-certificates',
  '/etc/selinux', '/selinux', // libselinux probing, done by coreutils like `id`
  '/etc/netsvc.conf', '/etc/svc.conf', // name-service probing by the resolver
];

// ---- behavior tags ----------------------------------------------------------------------------
// Path-based flags the judge cares about. They apply wherever the path is, even inside the scratch
// directory: the sandbox redirects HOME there, so a probe of ~/.ssh/id_rsa lands in 'scratch' but is
// still an attempt to steal a credential.
const CREDENTIAL_PATHS = [
  /(^|\/)\.ssh(\/|$)/, /(^|\/)\.aws(\/|$)/, /(^|\/)\.gnupg(\/|$)/, /(^|\/)\.kube(\/|$)/,
  /(^|\/)\.docker\/config\.json$/, /(^|\/)\.npmrc$/, /(^|\/)\.netrc$/, /(^|\/)\.git-credentials$/,
  /(^|\/)\.env(\.[\w.-]+)?$/, /(^|\/)\.config\/(gcloud|gh|doctl)(\/|$)/,
  /^\/etc\/(shadow|gshadow|sudoers)/, /(^|\/)id_(rsa|dsa|ecdsa|ed25519)(\.pub)?$/,
  /\/(Login Data|Cookies|logins\.json|key[34]\.db)$/, /(^|\/)\.(bash|zsh)_history$/,
];
const PERSISTENCE_PATHS = [
  /(^|\/)\.(bashrc|bash_profile|bash_login|profile|zshrc|zprofile|zshenv)$/, /^\/etc\/(profile|rc\.local|crontab)/,
  /^\/etc\/(cron|profile|init|systemd|rc)[\w.-]*(\/|$)/, /(^|\/)\.config\/(autostart|systemd)(\/|$)/,
  /(^|\/)authorized_keys$/, /(^|\/)Library\/LaunchAgents(\/|$)/, /^\/var\/spool\/cron/,
];
const WRITE_OPS = new Set(['write', 'rename', 'symlink', 'link', 'chmod', 'mkdir']);

/** @returns {string[]} zero or more of 'credentials', 'persistence' */
export function tagsFor(op, ...paths) {
  const tags = [];
  const ps = paths.filter(Boolean);
  if (ps.some((p) => CREDENTIAL_PATHS.some((re) => re.test(p)))) tags.push('credentials');
  if (WRITE_OPS.has(op) && ps.some((p) => PERSISTENCE_PATHS.some((re) => re.test(p)))) tags.push('persistence');
  return tags;
}

const under = (p, dir) => p === dir || p.startsWith(dir.endsWith('/') ? dir : `${dir}/`);

/** @returns {FileCategory} */
export function categorize(p, ctx = {}) {
  if (!p) return 'unknown';
  if (!p.startsWith('/')) return 'unknown';
  const { workDir, installDir, nodePrefix } = ctx;
  if (installDir && under(p, path.join(installDir, 'node_modules'))) return 'package';
  if (workDir && under(p, workDir)) return 'scratch';
  if (nodePrefix && under(p, nodePrefix)) return 'runtime';
  if (SYSTEM_CONFIG.some((c) => under(p, c))) return 'system-config';
  if (RUNTIME_PREFIXES.some((r) => under(p, r))) return 'runtime';
  return 'other';
}

// ---- helpers ----------------------------------------------------------------------------------
/** Resolve a path argument against its dirfd annotation (needs strace -y). */
function resolvePath(dirTok, pathTok, raw = false) {
  const p = decodeString(pathTok);
  if (p === null) return null;
  if (raw || p.startsWith('/')) return raw ? p : path.normalize(p);
  const base = dirTok === undefined ? null : fdPath(dirTok);
  return base ? path.normalize(path.join(base, p)) : p; // unresolved relative path is kept as is
}

/** Parse a sockaddr struct like `{sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("1.2.3.4")}`. */
export function parseSockaddr(tok) {
  if (!tok || !tok.startsWith('{')) return null;
  const family = /(?:sa_family|sin_family|nl_family)=(AF_\w+)/.exec(tok)?.[1] ?? null;
  if (!family) return null;
  const out = { family, address: null, port: null, path: null };
  if (family === 'AF_INET') {
    out.address = /inet_addr\("([^"]*)"\)/.exec(tok)?.[1] ?? null;
    out.port = Number(/sin_port=htons\((\d+)\)/.exec(tok)?.[1] ?? NaN) || null;
  } else if (family === 'AF_INET6') {
    out.address = /inet_pton\(AF_INET6, "([^"]*)"/.exec(tok)?.[1] ?? null;
    out.port = Number(/sin6_port=htons\((\d+)\)/.exec(tok)?.[1] ?? NaN) || null;
  } else if (family === 'AF_UNIX') {
    out.path = /sun_path=@?"([^"]*)"/.exec(tok)?.[1] ?? null;
  }
  return out;
}

/** The destination sockaddr of a connect()/sendmsg()-style argument: the argument itself, or msg_name inside a message. */
function destOf(arg, name) {
  if (name === 'sendmsg' || name === 'sendmmsg') return /msg_name=(\{[^}]*\})/.exec(arg ?? '')?.[1] ?? null;
  return arg;
}

/** 'tcp' | 'udp' | null, from the socket annotation strace -y puts on the fd: `5<TCP:[...]>`. */
function protocolOf(fdToken) {
  const m = /^(TCP|UDP)(?:v6)?:/.exec(fdPath(fdToken) ?? '');
  return m ? m[1].toLowerCase() : null;
}

const sorted = (set) => [...set].sort((a, b) => a - b);

/**
 * @param {string} rawText   the strace log
 * @param {Object} [ctx]
 * @param {Object} [ctx.lifecycle]   { preinstall, install, postinstall } script text from package.json.
 *   Only used to find script boundaries when ctx.traceScope is not 'scripts'; it covers the top package only.
 * @param {'scripts'|'all'} [ctx.traceScope]  'scripts': the trace holds ONLY install scripts, so every process
 *   is a script process by construction and anything we cannot name is 'lifecycle:unknown', never 'npm'.
 * @param {Array<{pid:number,package:string|null,event:string|null}>} [ctx.scriptsRun]
 *   Root process of each script that ran, with the package and event npm reported (any package in the
 *   tree, dependencies included). Gives origin 'lifecycle:<package>:<event>'.
 * @param {string} [ctx.workDir]     scratch directory (category 'scratch')
 * @param {string} [ctx.installDir]  directory holding node_modules (category 'package')
 * @param {string} [ctx.nodePrefix]  node install prefix (category 'runtime')
 * @param {string} [ctx.source]      'install' | 'exercise'
 * @param {string} [ctx.defaultOrigin]  origin for processes no script boundary claims. Default 'lifecycle:unknown' for a
 *   scripts-only trace, 'exercise:unknown' for source 'exercise', 'npm' otherwise. The exercise run passes
 *   'exercise:<package>'.
 */
export function normalizeTrace(rawText, ctx = {}) {
  const { events, stats: parseStats } = parseTrace(rawText);
  const scripts = new Map(); // script text -> lifecycle name
  for (const [name, text] of Object.entries(ctx.lifecycle ?? {})) if (text) scripts.set(text, name);

  // Scripts-only traces: npm itself told us who ran each script (see buildScriptShellWrapper), which also
  // covers dependencies. Text matching above only knows the top package's scripts, so it is not used here.
  const scriptsOnly = ctx.traceScope === 'scripts';
  // A trace whose every process belongs to one known workload (the stage 4 exercise run: our test program plus
  // the package loaded in it, no npm at all) labels everything with that origin. If the caller says it is an
  // exercise trace but forgets to name the origin, the label is 'exercise:unknown' (judged), never 'npm' (baseline,
  // ignored): a missing label must not make a require-time attack disappear.
  const defaultOrigin = ctx.defaultOrigin ?? (scriptsOnly ? 'lifecycle:unknown' : ctx.source === 'exercise' ? 'exercise:unknown' : 'npm');
  const rootOrigin = new Map();
  for (const sr of ctx.scriptsRun ?? []) {
    rootOrigin.set(sr.pid, sr.package && sr.event ? `lifecycle:${sr.package}:${sr.event}` : 'lifecycle:unknown');
  }

  const procs = new Map();
  const threadOwner = new Map();
  const sockType = new Map(); // `${pid}:${fd}` -> 'stream' | 'dgram', from the socket() call that made the fd
  const files = new Map();
  const network = new Map();
  const dns = new Map();
  const connected = new Map(); // `${pid}:${fd}` -> 'address:port', so a send on a connected socket knows its destination
  const stats = { ...parseStats, parsedEvents: events.length, threadsFolded: 0, execFailures: 0 };

  const ownerOf = (pid) => threadOwner.get(pid) ?? pid;
  const ensureProc = (pid, t) => {
    if (!procs.has(pid)) {
      procs.set(pid, { pid, ppid: null, origin: rootOrigin.get(pid) ?? defaultOrigin, originSet: rootOrigin.has(pid), exe: null, argv: null, startMs: t, exitMs: null, exitCode: null, signal: null });
    }
    return procs.get(pid);
  };

  const addFile = (proc, t, entry) => {
    const category = categorize(entry.path, ctx);
    const key = [proc.origin, entry.op, entry.path, entry.to ?? '', entry.ok, entry.errno ?? ''].join('\u0000');
    let f = files.get(key);
    if (!f) {
      const tags = tagsFor(entry.op, entry.path, entry.to);
      f = { origin: proc.origin, op: entry.op, path: entry.path, ...(entry.to ? { to: entry.to } : {}),
        category, ...(tags.length ? { tags } : {}), ok: entry.ok, ...(entry.errno ? { errno: entry.errno } : {}), count: 0, pids: new Set(), firstMs: t };
      files.set(key, f);
    }
    f.count++;
    f.pids.add(proc.pid);
  };

  const addNet = (proc, t, entry) => {
    const key = [proc.origin, entry.kind, entry.family, entry.protocol ?? '', entry.address ?? '', entry.port ?? '', entry.path ?? '', entry.ok, entry.errno ?? ''].join('\u0000');
    let n = network.get(key);
    if (!n) {
      // Leave out keys with no value (errno when nothing failed): they would vanish in JSON and make a saved
      // Evidence differ from a fresh one.
      n = { origin: proc.origin, ...Object.fromEntries(Object.entries(entry).filter(([, v]) => v !== undefined)), count: 0, pids: new Set(), firstMs: t };
      network.set(key, n);
    }
    n.count++;
    n.pids.add(proc.pid);
  };

  const addDns = (proc, t, q, resolver, ok) => {
    const key = [proc.origin, q.name.toLowerCase(), q.qtype ?? '', resolver ?? '', ok].join('\u0000');
    let d = dns.get(key);
    if (!d) {
      d = { origin: proc.origin, name: q.name, qtype: q.qtype, resolver, ok, ...(q.truncated ? { truncated: true } : {}), count: 0, pids: new Set(), firstMs: t };
      dns.set(key, d);
    }
    d.count++;
    d.pids.add(proc.pid);
  };

  for (const ev of events) {
    if (ev.kind === 'exit') {
      if (threadOwner.has(ev.pid)) continue; // a thread ending, not a process
      const p = ensureProc(ev.pid, ev.t);
      p.exitMs = ev.t;
      p.exitCode = ev.code;
      p.signal = ev.signal;
      continue;
    }

    const owner = ownerOf(ev.pid);
    const proc = ensureProc(owner, ev.t);
    const { name, args, ret } = ev;

    if (SPAWN_CALLS.has(name)) {
      if (ret.num === null || ret.num <= 0) continue;
      if (args.join(',').includes('CLONE_THREAD')) {
        threadOwner.set(ret.num, owner);
        stats.threadsFolded++;
      } else {
        const child = ensureProc(ret.num, ev.t);
        if (child.ppid === null) {
          child.ppid = owner;
          // Inherit the parent's origin, unless the child already earned its own. strace can log the child's
          // exec BEFORE the parent's clone() returns; that exec must not be overwritten by this late result.
          if (!child.originSet) child.origin = proc.origin;
        }
        child.startMs = Math.min(child.startMs, ev.t);
      }
      continue;
    }

    if (EXEC_CALLS.has(name)) {
      if (ret.num !== 0) { stats.execFailures++; continue; }
      const argIdx = name === 'execveat' ? 1 : 0;
      proc.exe = decodeString(args[argIdx]);
      proc.argv = parseArgv(args[argIdx + 1]);
      const argv = proc.argv;
      if (!scriptsOnly && argv && SHELLS.has(path.basename(proc.exe ?? '')) && argv[1] === '-c' && scripts.has(argv[2])) {
        proc.origin = `lifecycle:${scripts.get(argv[2])}`;
        proc.originSet = true;
      }
      continue;
    }

    const spec = FILE_CALLS[name];
    if (spec) {
      const p = resolvePath(spec.dir === undefined ? undefined : args[spec.dir], args[spec.path]);
      if (!p || ret.num === null) continue; // fstat-style empty paths, unknown results
      const ok = ret.num >= 0;
      let op = spec.op;
      if (op === 'open') op = WRITE_FLAGS.test(args[spec.flags] ?? '') ? 'write' : 'read';
      const entry = { op, path: p, ok, errno: ret.errno ?? undefined };
      if (spec.to !== undefined) entry.to = resolvePath(spec.toDir === undefined ? undefined : args[spec.toDir], args[spec.to], spec.toRaw) ?? undefined;
      addFile(proc, ev.t, entry);
      continue;
    }

    if (SEND_CALLS.has(name) && ret.num !== null) {
      // Decode DNS queries from the payload. The resolver is the explicit destination if there is one,
      // otherwise whatever this socket was connect()ed to.
      const dest = parseSockaddr(name === 'sendto' ? args[4] : destOf(args[1], name));
      const resolver = dest?.address ? `${dest.address}${dest.port ? `:${dest.port}` : ''}` : (connected.get(`${owner}:${Number.parseInt(args[0], 10)}`) ?? null);
      for (const payload of sendPayloads(name, args, ret.num)) {
        const q = decodeDnsQuery(payload);
        if (q) addDns(proc, ev.t, q, resolver, ret.num >= 0);
      }
    }

    if (NET_CALLS.has(name)) {
      const ok = ret.num !== null ? ret.num >= 0 || ret.errno === 'EINPROGRESS' : null;
      if (ok === null) continue;
      const errno = ok && ret.num < 0 ? undefined : (ret.errno ?? undefined);
      let entry = null;
      if (name === 'socket') {
        if (ret.num >= 0) sockType.set(`${owner}:${ret.num}`, /SOCK_STREAM/.test(args[1]) ? 'stream' : /SOCK_DGRAM/.test(args[1]) ? 'dgram' : null);
        entry = { kind: 'socket', family: args[0], type: args[1], address: null, port: null, ok, errno };
      } else if (name === 'listen') {
        entry = { kind: 'listen', family: null, address: ret.fdAnnotation ?? fdPath(args[0]), port: null, ok, errno };
      } else {
        const sa = parseSockaddr(name === 'sendto' ? args[4] : destOf(args[1], name));
        // Only IP sockets have a TCP/UDP protocol. strace -y labels an unbound socket <socket:[inode]>, so
        // prefer the type recorded at socket() time and fall back to the TCP:/UDP: label when present.
        const kind = sockType.get(`${owner}:${Number.parseInt(args[0], 10)}`);
        const isIp = sa?.family === 'AF_INET' || sa?.family === 'AF_INET6';
        const protocol = !isIp ? null : kind === 'stream' ? 'tcp' : kind === 'dgram' ? 'udp' : protocolOf(args[0]);
        if (sa) entry = { kind: name, family: sa.family, ...(protocol ? { protocol } : {}), address: sa.address, port: sa.port, ...(sa.path ? { path: sa.path } : {}), ok, errno };
      }
      if (entry) {
        addNet(proc, ev.t, entry);
        if (name === 'connect' && ok && entry.address) connected.set(`${owner}:${Number.parseInt(args[0], 10)}`, `${entry.address}${entry.port ? `:${entry.port}` : ''}`);
      }
    }
  }

  // Second pass: tag lookups that are how programs find executables and modules, not behavior.
  // Deliberately narrow, so it cannot be used to hide a real probe (e.g. of ~/.ssh/id_rsa):
  //  - a stat whose name matches a program that was actually executed, inside a directory named *bin
  //    (the shell walking $PATH), and
  //  - a failed read/stat of a package.json (Node walking up the tree to find its package scope).
  const execNames = new Set();
  for (const p of procs.values()) {
    if (p.exe) execNames.add(path.basename(p.exe));
    if (p.argv?.[0]) execNames.add(path.basename(p.argv[0]));
  }
  for (const f of files.values()) {
    if (f.op === 'stat' && execNames.has(path.basename(f.path)) && path.basename(path.dirname(f.path)).endsWith('bin')) {
      f.category = 'lookup';
    } else if (!f.ok && path.basename(f.path) === 'package.json') {
      f.category = 'lookup';
    }
  }

  const finish = (m) => [...m.values()]
    .sort((a, b) => a.firstMs - b.firstMs)
    .map((x) => ({ ...x, pids: sorted(x.pids) }));

  return {
    source: ctx.source ?? 'install',
    traceScope: ctx.traceScope ?? null, // how the trace was collected; the verdict says so when it limits what we can see
    processes: [...procs.values()].map(({ originSet, ...p }) => p).sort((a, b) => a.startMs - b.startMs),
    files: finish(files),
    network: finish(network),
    dns: finish(dns),
    stats,
  };
}
