// Renders an Evidence record as a short text report a person can read.
// Hides benign categories by default so what is left is what deserves attention.

const HIDDEN = new Set(['runtime', 'system-config', 'lookup']);
const MAX_LINES = 40;

const fmtMs = (ms) => `+${(ms / 1000).toFixed(3)}s`;
const clip = (s, n) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);

function processTree(procs) {
  const byParent = new Map();
  const known = new Set(procs.map((p) => p.pid));
  for (const p of procs) {
    const key = p.ppid !== null && known.has(p.ppid) ? p.ppid : null;
    if (!byParent.has(key)) byParent.set(key, []);
    byParent.get(key).push(p);
  }
  const lines = [];
  const walk = (parent, depth) => {
    for (const p of byParent.get(parent) ?? []) {
      const cmd = p.argv ? p.argv.map((a) => (/\s/.test(a) ? JSON.stringify(a) : a)).join(' ') : (p.exe ?? '(unknown)');
      const tag = p.origin === 'npm' ? '' : `  [${p.origin}]`;
      const status = p.signal ? `killed ${p.signal}` : `exit ${p.exitCode ?? '?'}`;
      lines.push(`${'  '.repeat(depth)}${p.pid} ${clip(cmd, 80)}  (${status})${tag}`);
      walk(p.pid, depth + 1);
    }
  };
  walk(null, 1);
  return lines;
}

const fileLine = (f) => {
  const target = f.to ? ` -> ${f.to}` : '';
  const result = f.ok ? '' : `  FAILED ${f.errno ?? ''}`;
  const times = f.count > 1 ? `  x${f.count}` : '';
  const tags = f.tags ? `  [${f.tags.join(', ')}]` : '';
  return `${f.op.padEnd(7)} ${f.path}${target}${result}${times}${tags}`;
};

const netLine = (n) => {
  const dest = n.path ?? (n.address ? `${n.address}${n.port ? `:${n.port}` : ''}` : '');
  const result = n.ok ? '' : `  FAILED ${n.errno ?? ''}`;
  const times = n.count > 1 ? `  x${n.count}` : '';
  // A UDP connect() only records a destination, so "ok" there does not mean anything was delivered.
  const note = n.protocol === 'udp' && n.ok ? '  (UDP: no delivery confirmation)' : '';
  return `${n.kind.padEnd(7)} ${n.family ?? ''}${n.protocol ? `/${n.protocol}` : ''} ${dest}${result}${times}${note}`.replace(/\s+$/, '');
};

// One line per distinct name, with the record types asked for (resolvers send A and AAAA together).
function dnsSummary(entries) {
  if (!entries.length) return 'none';
  const byName = new Map();
  for (const d of entries) {
    const key = d.name.toLowerCase();
    if (!byName.has(key)) byName.set(key, { name: d.name, types: new Set() });
    if (d.qtype) byName.get(key).types.add(d.qtype);
  }
  const all = [...byName.values()].map((n) => `${n.name}${n.types.size ? ` (${[...n.types].join(', ')})` : ''}`);
  return all.length > 3 ? `${all.slice(0, 3).join(', ')}, +${all.length - 3} more` : all.join(', ');
}

const dnsLine = (d) => {
  const via = d.resolver ? `  via ${d.resolver}` : '';
  const result = d.ok ? '' : '  FAILED';
  const times = d.count > 1 ? `  x${d.count}` : '';
  const cut = d.truncated ? '  (name cut off by the trace limit)' : '';
  return `${(d.qtype ?? '?').padEnd(5)} ${d.name}${via}${result}${times}${cut}`;
};

// glibc's name-service cache daemon probe: housekeeping, not behavior.
const isHousekeeping = (n) => n.family === 'AF_UNIX' && /\/nscd\/socket$/.test(n.path ?? '');

/** @param {ReturnType<import('./normalize.js').normalizeTrace>} ev */
export function renderReport(ev) {
  const out = [];
  // Package activity: install scripts, or (stage 4) the exercise program with the package loaded in it.
  // Labels follow the run, so an exercise report does not call the package's own behavior "npm's baseline".
  const exercise = ev.source === 'exercise';
  const isPkg = (o) => o.startsWith('lifecycle') || o.startsWith('exercise');
  const who = exercise ? 'Exercise' : 'Install-script';
  const lifecycleFiles = ev.files.filter((f) => isPkg(f.origin));
  const lifecycleNet = ev.network.filter((n) => isPkg(n.origin) && n.kind !== 'socket' && !isHousekeeping(n));
  const npmFiles = ev.files.filter((f) => !isPkg(f.origin));

  out.push(`BEHAVIOR REPORT (${ev.source})`);
  out.push('');
  out.push('Processes');
  out.push(...processTree(ev.processes));

  const credentials = lifecycleFiles.filter((f) => f.tags?.includes('credentials'));
  const persistence = lifecycleFiles.filter((f) => f.tags?.includes('persistence'));
  const outbound = lifecycleNet.filter((n) => n.kind === 'connect' && n.family !== 'AF_UNIX');
  out.push('', `Flags (${exercise ? 'exercise' : 'install-script'} behavior)`);
  out.push(`  credential-file access:  ${credentials.length ? `${credentials.reduce((a, f) => a + f.count, 0)} attempts, ${credentials.filter((f) => f.ok).length} succeeded` : 'none'}`);
  out.push(`  persistence writes:      ${persistence.length ? persistence.map((f) => f.path).join(', ') : 'none'}`);
  out.push(`  outbound connections:    ${outbound.length ? outbound.map((n) => `${n.address}:${n.port}${n.protocol ? `/${n.protocol}` : ''}${n.ok ? '' : ' (failed)'}`).join(', ') : 'none'}`);
  // In an exercise trace the root process is the test program itself; only what it spawned counts.
  out.push(`  processes spawned:       ${ev.processes.filter((p) => isPkg(p.origin) && (!exercise || p.ppid !== null)).length}`);
  const lifecycleDns = (ev.dns ?? []).filter((d) => isPkg(d.origin));
  out.push(`  dns lookups:             ${dnsSummary(lifecycleDns)}`);

  const shown = lifecycleFiles.filter((f) => !HIDDEN.has(f.category) && f.op !== 'stat');
  const probes = lifecycleFiles.filter((f) => !HIDDEN.has(f.category) && f.op === 'stat');
  out.push('', `${who} file activity (${shown.length} events, benign library/config reads hidden)`);
  for (const f of shown.slice(0, MAX_LINES)) out.push(`  ${f.category.padEnd(8)} ${fileLine(f)}`);
  if (shown.length > MAX_LINES) out.push(`  ... ${shown.length - MAX_LINES} more`);
  if (probes.length) {
    out.push(`  existence probes (stat/access): ${probes.length}`);
    for (const f of probes.slice(0, 10)) out.push(`    ${f.category.padEnd(8)} ${f.path}${f.ok ? '' : '  (not found)'}`);
    if (probes.length > 10) out.push(`    ... ${probes.length - 10} more`);
  }

  out.push('', `${who} network activity (${lifecycleNet.length} events)`);
  for (const n of lifecycleNet.slice(0, MAX_LINES)) out.push(`  ${netLine(n)}`);

  out.push('', `${who} DNS queries (${lifecycleDns.length} distinct)`);
  for (const d of lifecycleDns.slice(0, MAX_LINES)) out.push(`  ${dnsLine(d)}`);
  if (lifecycleDns.length > MAX_LINES) out.push(`  ... ${lifecycleDns.length - MAX_LINES} more`);

  const byCat = {};
  for (const f of npmFiles) byCat[f.category] = (byCat[f.category] ?? 0) + f.count;
  out.push('', `${exercise ? 'other' : "npm's own"} file activity (baseline): ${Object.entries(byCat).map(([k, v]) => `${k} ${v}`).join(', ') || 'none'}`);
  out.push(`trace health: ${ev.stats.rawLines} lines, ${ev.stats.unparsedLines} unparsed, ${ev.stats.threadsFolded} threads folded, ${ev.stats.execFailures} failed execs`);
  return out.join('\n');
}
