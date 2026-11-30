// Benign half, step 3: download each pinned tarball, verify it, and describe it the way the malicious fetch does,
// so eval:run and the summary work on it unchanged.
//
// This only DOWNLOADS. `npm pack <name>@<version>` fetches a tarball and writes it; nothing is installed and no script
// runs (and --ignore-scripts is set anyway). The package.json is read with `tar -O`, which writes to stdout, never to disk.
//
// The pin is the point: the candidates file froze a sha512 per package, and we recompute it ourselves from the bytes
// (not from anything npm prints). A mismatch is a recorded fetch-failed, never a silent substitute, because replacing
// the package would make the benign set depend on what the registry said today.
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { basename, join } from 'node:path';
import { cleanText } from './fetch.js';
import { validName, validVersion } from './benign-resolve.js';
import { ALGORITHM } from './select-benign.js';

const REGISTRY = 'https://registry.npmjs.org';
export const MAX_TARBALL_BYTES = 100 * 1024 * 1024;

class Fail extends Error {
  constructor(stage, message) { super(message); this.stage = stage; }
}

/**
 * The real download. Pinned registry (a stray .npmrc must not redirect it), no shell, scripts off.
 * @param {string} spec  name@version, already validated by the caller
 * @param {string} dest  directory the tarball is written into
 * @returns {string} path of the tarball
 */
export function npmPack(spec, dest, { exec = execFileSync } = {}) {
  mkdirSync(dest, { recursive: true });
  const out = exec('npm', ['pack', spec, '--ignore-scripts', '--json', `--registry=${REGISTRY}`, `--pack-destination=${dest}`], {
    encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], maxBuffer: 1 << 24,
  });
  const parsed = JSON.parse(out);
  const filename = Array.isArray(parsed) ? parsed[0]?.filename : undefined;
  // npm tells us the file name; it is only trusted if it is a plain name (no directory part to walk out of dest).
  if (typeof filename !== 'string' || filename === '' || filename !== basename(filename) || filename.includes('\\') || filename === '..') {
    throw new Error(`npm pack gave a file name that is not a plain file name: ${cleanText(String(filename))}`);
  }
  return join(dest, filename);
}

const sha256 = (buf) => createHash('sha256').update(buf).digest('hex');
const integrityOf = (buf) => `sha512-${createHash('sha512').update(buf).digest('base64')}`;
// Same rule as the resolver: a script npm would run is a non-empty string.
const declared = (v) => typeof v === 'string' && v.trim() !== '';

function readPackageJson(tarball) {
  let text;
  try {
    text = execFileSync('tar', ['-xzOf', tarball, 'package/package.json'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], maxBuffer: 1 << 24 });
  } catch {
    throw new Fail('bad-package-json', 'the tarball has no package/package.json');
  }
  let pkg;
  try { pkg = JSON.parse(text); } catch { throw new Fail('bad-package-json', 'package.json is not valid JSON'); }
  if (!pkg || typeof pkg !== 'object' || Array.isArray(pkg)) throw new Fail('bad-package-json', 'package.json is not an object');
  return pkg;
}

/**
 * @param {{id:string, name:string, version:string, integrity:string, declaresInstallScript:boolean}} row one entry of the benign draw
 * @param {{pack?:(spec:string, dest:string)=>string, workDir:string, maxBytes?:number}} o
 * @returns a result record; never throws.
 */
export function fetchBenignSample(row, { pack = npmPack, workDir, maxBytes = MAX_TARBALL_BYTES }) {
  try {
    // A name or version goes into argv, so nothing that is not a plain package name / version gets that far.
    if (!validName(row.name) || !validVersion(row.version)) throw new Fail('argv', 'the draw row has a name or version that is not a plain package name and version');
    // The directory comes from a hash, never from the name (names are text from outside).
    const dest = join(workDir, createHash('sha256').update(String(row.id)).digest('hex').slice(0, 16), 'tarball');
    rmSync(dest, { recursive: true, force: true });
    let tarball;
    try {
      tarball = pack(`${row.name}@${row.version}`, dest);
      const size = statSync(tarball).size;
      if (size > maxBytes) throw new Fail('too-large', `${size} bytes exceeds the ${maxBytes} byte cap`);
    } catch (e) {
      if (e instanceof Fail) throw e;
      throw new Fail('pack', cleanText(e?.message ?? e));
    }
    const bytes = readFileSync(tarball);
    if (integrityOf(bytes) !== row.integrity) throw new Fail('integrity', 'the downloaded tarball does not match the pinned integrity (sha512)');
    const pkg = readPackageJson(tarball);
    const s = pkg.scripts && typeof pkg.scripts === 'object' && !Array.isArray(pkg.scripts) ? pkg.scripts : {};
    const lifecycle = { preinstall: declared(s.preinstall), install: declared(s.install), postinstall: declared(s.postinstall) };
    return {
      id: row.id,
      status: 'ok',
      tarball,
      tarballSha256: sha256(bytes),
      lifecycle,
      declaredName: typeof pkg.name === 'string' ? cleanText(pkg.name) : null,
      nameMatches: pkg.name === row.name,
      // The registry's metadata is not required to agree with the tarball; the tarball is the truth. A disagreement is recorded.
      registryLifecycleMatches: Object.values(lifecycle).some(Boolean) === row.declaresInstallScript,
    };
  } catch (e) {
    return { id: row.id, status: 'fetch-failed', stage: e instanceof Fail ? e.stage : 'unexpected', reason: cleanText(e?.message ?? e) };
  }
}

/** Only a benign draw: the same CLI must not be pointed at the malicious one. */
export function assertBenignDraw(draw) {
  if (!draw || typeof draw !== 'object') throw new Error('the draw is missing or not an object');
  if (draw.algorithm !== ALGORITHM) throw new Error(`not a benign draw (algorithm ${cleanText(String(draw.algorithm))}, expected ${ALGORITHM})`);
  if (!Array.isArray(draw.samples)) throw new Error('the draw has no samples list');
}

/** One result per sample, in draw order; writes <out>/fetched.json in the shape eval:run reads. */
export function fetchBenignAll(draw, { out, pack = npmPack, maxBytes }) {
  assertBenignDraw(draw);
  mkdirSync(out, { recursive: true });
  const results = draw.samples.map((row) => ({ ...fetchBenignSample(row, { pack, workDir: join(out, 'work'), maxBytes }), subtype: row.subtype, label: row.label }));
  writeFileSync(join(out, 'fetched.json'), `${JSON.stringify({ draw: { seed: draw.seed, datasetCommit: draw.datasetCommit }, results }, null, 2)}\n`);
  return results;
}

export function parseFetchBenignArgs(argv) {
  const o = { out: undefined, draw: 'datasets/benign-draw.json' };
  for (const a of argv) {
    if (a.startsWith('--out=')) o.out = a.slice('--out='.length);
    else if (a.startsWith('--draw=')) o.draw = a.slice('--draw='.length);
    else throw new Error(`unknown option ${a}`);
  }
  if (!o.out) throw new Error('--out=<directory> is required');
  if (!o.draw) throw new Error('--draw= must not be empty');
  return o;
}
