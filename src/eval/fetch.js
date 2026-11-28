// Turn one row of the sample draw into a tarball that installPackage() can take.
//
// A Datadog sample is an encrypted ZIP holding an extracted package DIRECTORY (<tmp>/<name>/package/...),
// not a tarball. So: read the ZIP, check it is safe to extract, extract it into a fresh scratch directory,
// find package/, and pack it with packDirectory() (which never runs the package's scripts).
//
// Nothing here executes sample code: unzip and npm pack (hooks stripped, --ignore-scripts) only move bytes.
// Samples are hostile input, so every way a ZIP can lie becomes a recorded `fetch-failed` with a stage
// and a reason, and the run continues. A broken sample must not hide the other 29, and the failures are
// themselves a number we report.
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { packDirectory } from '../install/pack-fixture.js';

export const ZIP_PASSWORD = 'infected'; // the dataset's published password; it stops antivirus, it is not a secret
export const MAX_UNCOMPRESSED_BYTES = 200 * 1024 * 1024; // zip-bomb guard
// Real samples keep package/ under the temp path of whoever built the dataset, e.g.
// var/folders/rs/<id>/T/tmp<x>/package (7 levels). 16 is generous but still bounded; a miss says so.
const MAX_SEARCH_DEPTH = 16;

const sha256 = (buf) => createHash('sha256').update(buf).digest('hex');
// Text from a sample (paths, error messages) is attacker-controlled: no control characters, bounded length.
export const cleanText = (s) => String(s).replace(/[\x00-\x1f\x7f]/g, '?').slice(0, 200);

/** First ZIP entry name that could write outside the extraction directory, or null. */
export function unsafeEntry(names) {
  for (const name of names) {
    if (name.startsWith('/') || name.includes('\\') || name.split('/').includes('..')) return name;
  }
  return null;
}

// The tool's own error line (stderr) is more useful than "Command failed: ...".
const firstLine = (e) => String(e.stderr || e.message).split('\n').find((l) => l.trim()) ?? 'unknown error';
const QUIET = { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] };

class Fail extends Error {
  constructor(stage, reason) {
    super(reason);
    this.stage = stage;
  }
}

function hasSymlink(dir) {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    if (e.isSymbolicLink()) return true;
    if (e.isDirectory() && hasSymlink(join(dir, e.name))) return true;
  }
  return false;
}

/** Directories named "package" that hold a package.json, searched breadth-first. */
function findPackageDirs(root) {
  const found = [];
  let level = [root];
  for (let depth = 0; depth < MAX_SEARCH_DEPTH && level.length; depth++) {
    const next = [];
    for (const dir of level) {
      for (const e of readdirSync(dir, { withFileTypes: true })) {
        if (!e.isDirectory()) continue;
        const full = join(dir, e.name);
        if (e.name === 'package' && readdirSync(full).includes('package.json')) found.push(full);
        next.push(full);
      }
    }
    level = next;
  }
  return found;
}

/**
 * @param {{id:string, name:string, version:string}} row  one entry of the draw
 * @param {{readZip:(row:object)=>Buffer, workDir:string, maxBytes?:number}} opts
 *   readZip supplies the ZIP bytes (the CLI reads them from the dataset clone; tests hand in buffers).
 * @returns a result record; never throws.
 */
export function fetchSample(row, { readZip, workDir, maxBytes = MAX_UNCOMPRESSED_BYTES }) {
  // Directory names come from a hash, never from the package name: names are attacker-controlled.
  const sampleDir = join(workDir, sha256(Buffer.from(row.id)).slice(0, 16));
  try {
    let zip;
    try {
      zip = readZip(row);
    } catch (e) {
      throw new Fail('read-zip', firstLine(e));
    }
    mkdirSync(sampleDir, { recursive: true });
    const zipFile = join(sampleDir, 'sample.zip');
    writeFileSync(zipFile, zip);
    const zipSha256 = sha256(zip);

    let names;
    let total;
    try {
      names = execFileSync('unzip', ['-Z1', zipFile], { ...QUIET, maxBuffer: 1 << 26 }).split('\n').filter(Boolean);
      const t = /(\d+) files?, (\d+) bytes uncompressed/.exec(execFileSync('unzip', ['-Zt', zipFile], QUIET));
      total = t ? Number(t[2]) : Infinity;
    } catch (e) {
      throw new Fail('list-zip', firstLine(e));
    }
    const bad = unsafeEntry(names);
    if (bad !== null) throw new Fail('unsafe-path', `entry would escape the extraction directory: ${cleanText(bad)}`);
    if (total > maxBytes) throw new Fail('too-large', `${total} bytes uncompressed exceeds the ${maxBytes} byte cap`);

    // A rerun starts clean: no files left over from an earlier extraction, and unzip never stops to ask
    // "replace?" (it would hang waiting for a key).
    const extracted = join(sampleDir, 'extracted');
    rmSync(extracted, { recursive: true, force: true });
    try {
      execFileSync('unzip', ['-q', '-o', '-P', ZIP_PASSWORD, '-d', extracted, zipFile], QUIET);
    } catch (e) {
      throw new Fail('extract', firstLine(e));
    }
    if (hasSymlink(extracted)) throw new Fail('symlink', 'sample contains a symbolic link');

    const dirs = findPackageDirs(extracted);
    if (dirs.length === 0) throw new Fail('no-package-dir', `no package/ directory with a package.json within ${MAX_SEARCH_DEPTH} levels`);
    if (dirs.length > 1) throw new Fail('ambiguous-package-dir', `${dirs.length} package/ directories`);

    let pkg;
    try {
      pkg = JSON.parse(readFileSync(join(dirs[0], 'package.json'), 'utf8'));
    } catch {
      throw new Fail('bad-package-json', 'package.json is not valid JSON');
    }

    const tgzDir = join(sampleDir, 'tarball');
    rmSync(tgzDir, { recursive: true, force: true });
    mkdirSync(tgzDir, { recursive: true });
    let tarball;
    try {
      tarball = packDirectory(dirs[0], tgzDir);
    } catch (e) {
      throw new Fail('pack', firstLine(e));
    }
    const s = pkg && typeof pkg.scripts === 'object' && pkg.scripts ? pkg.scripts : {};
    return {
      id: row.id,
      status: 'ok',
      zipSha256,
      tarball,
      tarballSha256: sha256(readFileSync(tarball)),
      // Does the package declare an install-time script? Detection at install time can only happen if it does.
      lifecycle: { preinstall: Boolean(s.preinstall), install: Boolean(s.install), postinstall: Boolean(s.postinstall) },
      declaredName: typeof pkg.name === 'string' ? cleanText(pkg.name) : null,
      nameMatches: pkg.name === row.name,
    };
  } catch (e) {
    return { id: row.id, status: 'fetch-failed', stage: e instanceof Fail ? e.stage : 'unexpected', reason: cleanText(e.message) };
  }
}

/**
 * Fetch every sample of a draw from a local clone of the dataset. The clone must be at the draw's pinned
 * commit, otherwise "the same draw" would silently mean different files.
 * @returns {object[]} one result record per sample, in draw order
 */
export function fetchAll(draw, { dataset, out }) {
  const git = (args, enc = 'utf8') => execFileSync('git', ['-C', dataset, ...args], { encoding: enc, maxBuffer: 1 << 29, stdio: ['ignore', 'pipe', 'pipe'] });
  const head = git(['rev-parse', 'HEAD']).trim();
  if (head !== draw.datasetCommit) throw new Error(`dataset clone is at ${head.slice(0, 10)} but the draw is pinned to ${draw.datasetCommit.slice(0, 10)}`);
  mkdirSync(out, { recursive: true });
  const readZip = (row) => git(['show', `${draw.datasetCommit}:${row.zipPath}`], 'buffer');
  const results = draw.samples.map((row) => ({ ...fetchSample(row, { readZip, workDir: join(out, 'work') }), subtype: row.subtype, label: row.label }));
  writeFileSync(join(out, 'fetched.json'), `${JSON.stringify({ draw: { seed: draw.seed, datasetCommit: draw.datasetCommit }, results }, null, 2)}\n`);
  return results;
}

export function summarize(results) {
  const ok = results.filter((r) => r.status === 'ok');
  const failedByStage = {};
  for (const r of results.filter((x) => x.status !== 'ok')) failedByStage[r.stage] = (failedByStage[r.stage] ?? 0) + 1;
  return {
    total: results.length,
    ok: ok.length,
    failed: results.length - ok.length,
    failedByStage,
    declaresInstallScript: ok.filter((r) => Object.values(r.lifecycle).some(Boolean)).length,
    nameMismatch: ok.filter((r) => !r.nameMatches).map((r) => r.id),
  };
}

// node src/eval/fetch.js --dataset=<clone> --out=<scratch dir> [--draw=datasets/malicious-draw.json]
if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  const arg = (n, d) => process.argv.find((a) => a.startsWith(`--${n}=`))?.slice(n.length + 3) ?? d;
  const dataset = arg('dataset');
  const out = arg('out');
  if (!dataset || !out) throw new Error('usage: node src/eval/fetch.js --dataset=<clone of the Datadog dataset> --out=<scratch dir> [--draw=<draw.json>]');
  const draw = JSON.parse(readFileSync(arg('draw', 'datasets/malicious-draw.json'), 'utf8'));
  const results = fetchAll(draw, { dataset, out });
  console.log(JSON.stringify(summarize(results), null, 2));
  for (const r of results.filter((x) => x.status !== 'ok')) console.log(`FAILED ${r.id}  [${r.stage}] ${r.reason}`);
  console.log(`results: ${join(out, 'fetched.json')}`);
}
