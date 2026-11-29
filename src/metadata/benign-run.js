#!/usr/bin/env node
// Measure stage 2's false positives on packages we know are benign, and print the result as Markdown.
//   npm run live:metadata > out.md
// Output is saved, with commentary, in docs/live-runs/metadata.md.
//
// The benign sets, all offline and all real manifests:
//   1. the repo's own fixtures and examples/mandelbrot (simulations and a demo project: expected findings shown)
//   2. every package in examples/mandelbrot/package-lock.json: the NAME is checked for all of them; the full
//      manifest is checked for those whose tarball is already in the local npm cache (read with `tar -xzO`, only
//      package.json is extracted, to stdout, nothing is unpacked or run)
//   3. every package bundled inside the npm that runs this script (lib/node_modules/npm/node_modules)
//   4. this repo's own node_modules
// Nothing here installs, requires or executes a package.
import { spawnSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkMetadata, printable } from './metadata.js';
import { buildIndex, findTyposquat } from './typosquat.js';
import { POPULAR } from './popular.js';
import { checkPath, formatReport } from './cli.js';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const POPULAR_SET = new Set(POPULAR);
const out = [];
const say = (s = '') => out.push(s);

/** Every package.json directly under a node_modules directory (scoped ones included). */
function manifestsIn(nm) {
  const found = [];
  if (!existsSync(nm)) return found;
  for (const e of readdirSync(nm)) {
    if (e.startsWith('.')) continue;
    const dirs = e.startsWith('@') ? readdirSync(join(nm, e)).map((s) => join(nm, e, s)) : [join(nm, e)];
    for (const d of dirs) if (existsSync(join(d, 'package.json'))) found.push(d);
  }
  return found;
}

/** The package.json inside a cached tarball, or null. Lists first, then extracts that one file to stdout. */
function manifestFromTarball(tgz) {
  const list = spawnSync('tar', ['-tzf', tgz], { encoding: 'utf8' });
  if (list.status !== 0) return null;
  const entry = list.stdout.split('\n').filter((p) => /^[^/]+\/package\.json$/.test(p))[0];
  if (!entry) return null;
  const got = spawnSync('tar', ['-xzOf', tgz, entry], { encoding: 'utf8', maxBuffer: 4 << 20 });
  if (got.status !== 0) return null;
  try { return JSON.parse(got.stdout); } catch { return null; }
}

function cachePathFor(integrity) {
  const [algo, b64] = String(integrity).split('-');
  if (algo !== 'sha512' || !b64) return null;
  const hex = Buffer.from(b64, 'base64').toString('hex');
  return join(homedir(), '.npm/_cacache/content-v2/sha512', hex.slice(0, 2), hex.slice(2, 4), hex.slice(4));
}

/** Summarize full reports for one benign set: counts by rule and severity, and every MEDIUM+ finding by name. */
function summarize(title, reports) {
  say(`### ${title}`);
  say();
  const notPopular = reports.filter((r) => !POPULAR_SET.has(r.package.name));
  const flagged = reports.filter((r) => r.findings.some((f) => f.severity === 'HIGH' || f.severity === 'MEDIUM'));
  const squats = reports.filter((r) => r.signals.typosquatOf);
  say(`- packages checked: **${reports.length}** (${notPopular.length} of them not in the popular list, so their name could be flagged at all)`);
  say(`- TYPOSQUAT flags: **${squats.length}**`);
  say(`- packages with any HIGH or MEDIUM finding: **${flagged.length}**`);
  const counts = new Map();
  for (const r of reports) for (const f of r.findings) {
    const k = `${f.severity} ${f.rule}`;
    counts.set(k, (counts.get(k) ?? 0) + 1);
  }
  const order = { HIGH: 0, MEDIUM: 1, LOW: 2, INFO: 3 };
  say();
  say('| severity | rule | packages |');
  say('|---|---|---|');
  for (const [k, n] of [...counts].sort((a, b) => order[a[0].split(' ')[0]] - order[b[0].split(' ')[0]] || b[1] - a[1])) {
    const [sev, rule] = k.split(' ');
    say(`| ${sev} | ${rule} | ${n} |`);
  }
  const shown = reports.filter((r) => r.findings.some((f) => f.severity !== 'INFO'));
  if (shown.length) {
    say();
    say('Every finding above INFO, by package:');
    say();
    say('```');
    for (const r of shown) {
      for (const f of r.findings.filter((x) => x.severity !== 'INFO')) {
        say(`${r.package.name}@${r.package.version}  [${f.severity}] ${f.rule}: ${printable(f.summary, 300)}`);
      }
    }
    say('```');
  }
  say();
}

// --- 1. fixtures and the demo project ---
say('### 1. Repo fixtures and the demo project (full report each)');
say();
say('```');
const fixtureDirs = readdirSync(join(ROOT, 'test/fixtures')).map((d) => join(ROOT, 'test/fixtures', d))
  .filter((d) => existsSync(join(d, 'package.json')));
for (const d of [...fixtureDirs, join(ROOT, 'test/fixtures/dep-hostile-top/bundled/taster-evil-dep'), join(ROOT, 'examples/mandelbrot')]) {
  if (!existsSync(join(d, 'package.json'))) continue;
  say(`$ node src/metadata/cli.js ${d.slice(ROOT.length + 1)}`);
  say(formatReport(checkPath(d)));
  say();
}
say('```');
say();

// --- 2. the mandelbrot lockfile ---
const lock = JSON.parse(readFileSync(join(ROOT, 'examples/mandelbrot/package-lock.json'), 'utf8'));
const entries = Object.entries(lock.packages ?? {}).filter(([k]) => k.startsWith('node_modules/'));
const names = entries.map(([k, v]) => ({ name: k.slice(k.lastIndexOf('node_modules/') + 13), ...v }));
say('### 2. examples/mandelbrot/package-lock.json');
say();
const nameHits = names.map((e) => ({ e, hit: findTyposquat(e.name) })).filter((x) => x.hit);
say(`Name check on every locked package: **${names.length}** names (${names.filter((e) => !POPULAR_SET.has(e.name)).length} not in the popular list), **${nameHits.length}** flagged as typosquats.`);
for (const { e, hit } of nameHits) say(`- ${printable(e.name)} -> ${hit.target} (${hit.technique}, distance ${hit.distance})`);
say();
const cachedReports = [];
const uncached = [];
for (const e of names) {
  const p = cachePathFor(e.integrity);
  const m = p && existsSync(p) && statSync(p).isFile() ? manifestFromTarball(p) : null;
  if (m) cachedReports.push(checkMetadata(m));
  else uncached.push(e.name);
}
say(`Full manifest check: ${cachedReports.length} of ${names.length} tarballs were in the local npm cache (the other ${uncached.length} are mostly platform-specific optional binaries for other OSes, never downloaded here).`);
say();
summarize('2b. mandelbrot tree, full manifests from the npm cache', cachedReports);

// --- 3. npm's own dependency tree ---
const npmNm = join(dirname(dirname(process.execPath)), 'lib/node_modules/npm/node_modules');
const npmReports = manifestsIn(npmNm).map((d) => checkMetadata(JSON.parse(readFileSync(join(d, 'package.json'), 'utf8')),
  { hasBindingGyp: existsSync(join(d, 'binding.gyp')) }));
const npmVersion = (() => { try { return JSON.parse(readFileSync(join(npmNm, '../package.json'), 'utf8')).version; } catch { return '?'; } })();
summarize(`3. packages bundled with npm ${npmVersion} (Node ${process.version})`, npmReports);

// --- 4. this repo's node_modules ---
const repoReports = manifestsIn(join(ROOT, 'node_modules')).map((d) => checkMetadata(JSON.parse(readFileSync(join(d, 'package.json'), 'utf8')),
  { hasBindingGyp: existsSync(join(d, 'binding.gyp')) }));
summarize('4. this repo\'s node_modules', repoReports);

// --- 5. leave-one-out on the popular list itself ---
// Every popular name is a legitimate package. Remove it from the list and ask whether the remaining list would
// flag it: that is how often the thresholds hit a real package that happens to sit near another popular one,
// i.e. what the "exact match is never a squat" shield is protecting. Those packages are only safe because they
// are on the list, so the number says how much a stale list would hurt.
const loo = [];
for (const p of POPULAR) {
  const hit = findTyposquat(p, buildIndex(POPULAR.filter((n) => n !== p)));
  if (hit) loo.push({ p, hit });
}
say('### 5. Leave-one-out on the popular list');
say();
say(`Each of the ${POPULAR.length} popular names, checked against the list with itself removed: **${loo.length}** would be flagged.`);
say();
say('```');
for (const { p, hit } of loo) say(`${p.padEnd(28)} -> ${hit.target} (${hit.technique}, distance ${hit.distance})`);
say('```');
say();

// --- totals ---
const all = [...cachedReports, ...npmReports, ...repoReports];
const uniqueNames = new Set([...names.map((e) => e.name), ...all.map((r) => r.package.name)]);
const allSquats = new Set([...nameHits.map((x) => x.e.name), ...all.filter((r) => r.signals.typosquatOf).map((r) => r.package.name)]);
say('### Totals over the benign sets (2-4)');
say();
say(`- distinct benign package names: **${uniqueNames.size}** (${[...uniqueNames].filter((n) => !POPULAR_SET.has(n)).length} not in the popular list)`);
say(`- names flagged TYPOSQUAT: **${allSquats.size}**${allSquats.size ? `: ${[...allSquats].map((n) => printable(n)).join(', ')}` : ''}`);
say(`- full manifests checked: **${all.length}**; with a HIGH finding: **${all.filter((r) => r.findings.some((f) => f.severity === 'HIGH')).length}**; with a MEDIUM finding: **${all.filter((r) => r.findings.some((f) => f.severity === 'MEDIUM')).length}**`);

console.log(out.join('\n'));
