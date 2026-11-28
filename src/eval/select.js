// Draw a reproducible sample of malicious packages from the Datadog dataset, WITHOUT reading any sample.
//
// Input is only the dataset's file listing (`git ls-tree -r HEAD`): paths and git blob ids, no contents.
// Same dataset commit + same seed + same counts => the same draw, on any machine.
//
// Why the draw looks the way it does:
//  - Candidates are SORTED before drawing, so the result does not depend on the order git prints them.
//  - One sample per package NAME. The dataset holds campaigns (one name, many near-identical versions);
//    drawing per version would let one campaign fill the sample and inflate every number we report.
//  - Strata (malicious_intent vs compromised_lib) get fixed quotas. They behave differently: one is
//    purpose-built malware, the other is a normally-useful package that was hijacked later.
//  - The seed is a string recorded in the output, so anyone can redo the draw. Nobody hand-picks samples:
//    choosing ones we expect to catch would inflate the detection rate.
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { pathToFileURL } from 'node:url';

export const ALGORITHM = 'select-v1';

// A line of `git ls-tree -r HEAD`: "<mode> blob <oid>\t<path>".
const TREE_LINE = /^\d+ blob ([0-9a-f]{40,64})\t(.+)$/;
const SAMPLE_PATH = /^samples\/npm\/(malicious_intent|compromised_lib)\/([^/]+)\/([^/]+)\/[^/]+\.zip$/;

/** Dataset directory names flatten "/" into "@": "@scope@pkg" is "@scope/pkg". (Checked against package.json at extract time.) */
export function packageNameFromDir(dir) {
  if (dir.startsWith('@')) {
    const i = dir.indexOf('@', 1);
    if (i > 0) return `${dir.slice(0, i)}/${dir.slice(i + 1)}`;
  }
  return dir;
}

/** @returns {{subtype:string, dirName:string, name:string, version:string, zipPath:string, gitBlob:string}[]} sorted */
export function parseCandidates(treeLines) {
  const out = [];
  for (const line of treeLines) {
    const m = TREE_LINE.exec(line);
    if (!m) continue;
    const p = SAMPLE_PATH.exec(m[2]);
    if (!p) continue;
    out.push({ subtype: p[1], dirName: p[2], name: packageNameFromDir(p[2]), version: p[3], zipPath: m[2], gitBlob: m[1] });
  }
  return out.sort((a, b) => (a.zipPath < b.zipPath ? -1 : a.zipPath > b.zipPath ? 1 : 0));
}

// Small deterministic PRNG (mulberry32), seeded from a string via sha256. Not for security: for repeatability.
export function rng(seedString) {
  let a = createHash('sha256').update(seedString).digest().readUInt32BE(0);
  return () => {
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/**
 * @param {string[]} treeLines
 * @param {{seed:string, quotas:Record<string,number>}} opts  quotas e.g. {malicious_intent:24, compromised_lib:6}
 */
export function selectSamples(treeLines, { seed, quotas }) {
  const candidates = parseCandidates(treeLines);
  const random = rng(seed);
  const rows = [];
  for (const subtype of Object.keys(quotas).sort()) {
    const byName = new Map();
    for (const c of candidates) {
      if (c.subtype !== subtype) continue;
      if (!byName.has(c.name)) byName.set(c.name, []);
      byName.get(c.name).push(c);
    }
    const names = [...byName.keys()].sort();
    if (names.length < quotas[subtype]) throw new Error(`only ${names.length} ${subtype} packages, asked for ${quotas[subtype]}`);
    // Partial Fisher-Yates: the first `quota` slots end up a uniform random choice of names.
    for (let i = 0; i < quotas[subtype]; i++) {
      const j = i + Math.floor(random() * (names.length - i));
      [names[i], names[j]] = [names[j], names[i]];
      const versions = byName.get(names[i]); // already sorted by path
      const pick = versions[Math.floor(random() * versions.length)];
      rows.push({ id: `npm:${pick.name}@${pick.version}`, ecosystem: 'npm', label: 'malicious', ...pick, source: 'datadog' });
    }
  }
  return rows;
}

function arg(name, fallback) {
  const hit = process.argv.find((a) => a.startsWith(`--${name}=`));
  return hit ? hit.slice(name.length + 3) : fallback;
}

// node src/eval/select.js --dataset=<clone dir> [--seed=...] [--malicious=24] [--compromised=6] [--out=datasets/malicious-draw.json]
if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  const dataset = arg('dataset');
  if (!dataset) throw new Error('--dataset=<path to a clone of DataDog/malicious-software-packages-dataset> is required');
  const seed = arg('seed', 'taster-eval-2026-11');
  const quotas = { malicious_intent: Number(arg('malicious', 24)), compromised_lib: Number(arg('compromised', 6)) };
  const out = arg('out', 'datasets/malicious-draw.json');
  const git = (...a) => execFileSync('git', ['-C', dataset, ...a], { encoding: 'utf8', maxBuffer: 1 << 28 });
  const commit = git('rev-parse', 'HEAD').trim();
  const rows = selectSamples(git('ls-tree', '-r', 'HEAD').split('\n'), { seed, quotas });
  mkdirSync(dirname(out), { recursive: true });
  writeFileSync(out, `${JSON.stringify({ algorithm: ALGORITHM, source: 'https://github.com/DataDog/malicious-software-packages-dataset', datasetCommit: commit, seed, quotas, samples: rows }, null, 2)}\n`);
  console.log(`wrote ${rows.length} samples to ${out} (dataset ${commit.slice(0, 10)}, seed "${seed}")`);
}
