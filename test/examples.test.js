// The example projects (examples/): Mandelbrot with exactly one extra package each, and one tiny project for -v.
// These tests need no sandbox. They pin what makes the examples trustworthy to point at in a demo:
//  - a variant differs from examples/mandelbrot by ONE dependency (so "what caused this" has a one-file answer),
//  - the readable source in extra-package/ is what is inside vendor/*.tgz (it cannot drift),
//  - the extra packages are inert on a real machine (no writes, no processes, only reserved addresses),
//  - the README of each states its expected verdict. WHAT the check really says is verified on the VM
//    (npm run live:examples), not here.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, relative } from 'node:path';
import test from 'node:test';
import { findTyposquat } from '../src/metadata/typosquat.js';
import { packFixture } from '../src/install/pack-fixture.js';
import { EXAMPLES, SPEC } from '../scripts/build-examples.js';

const BASE = join(EXAMPLES, 'mandelbrot');
const json = (p) => JSON.parse(readFileSync(p, 'utf8'));
const variants = SPEC.filter((s) => s.kind === 'variant');
const srcDir = (s) => join(EXAMPLES, s.dir, s.kind === 'variant' ? 'extra-package' : 'package-source');
const tgzOf = (s) => { const d = join(EXAMPLES, s.dir, 'vendor'); const f = existsSync(d) ? readdirSync(d).filter((x) => x.endsWith('.tgz')) : []; assert.equal(f.length, 1, `${s.dir}/vendor must hold exactly one .tgz`); return join(d, f[0]); };
const files = (dir, skip = []) => readdirSync(dir, { recursive: true }).filter((f) => statSync(join(dir, f)).isFile() && !skip.some((x) => f.startsWith(x))).sort();
const sha = (p) => createHash('sha256').update(readFileSync(p)).digest('hex');

test('every example has its project files, one vendored tarball, readable source and a README', () => {
  for (const s of SPEC) {
    const d = join(EXAMPLES, s.dir);
    for (const f of ['package.json', 'package-lock.json', 'README.md']) assert.ok(existsSync(join(d, f)), `${s.dir}/${f}`);
    assert.ok(existsSync(join(srcDir(s), 'package.json')), `${s.dir}: readable source of the extra package`);
    tgzOf(s);
  }
});

test('a variant is Mandelbrot plus exactly one dependency: src/ identical, package.json differs by one line, the lockfile only gains entries', () => {
  for (const s of variants) {
    const d = join(EXAMPLES, s.dir);
    assert.deepEqual(files(join(d, 'src')), files(join(BASE, 'src')), `${s.dir}: same source files`);
    for (const f of files(join(BASE, 'src'))) assert.equal(sha(join(d, 'src', f)), sha(join(BASE, 'src', f)), `${s.dir}/src/${f}`);
    const a = json(join(BASE, 'package.json')), b = json(join(d, 'package.json'));
    const added = Object.keys(b.dependencies).filter((k) => !(k in a.dependencies));
    assert.equal(added.length, 1, `${s.dir}: exactly one added dependency, got ${added}`);
    assert.equal(added[0], s.pkg);
    assert.match(b.dependencies[s.pkg], /^file:vendor\/[\w.-]+\.tgz$/);
    assert.deepEqual({ ...b, dependencies: a.dependencies }, a, `${s.dir}: nothing else in package.json changed`);
    const la = json(join(BASE, 'package-lock.json')), lb = json(join(d, 'package-lock.json'));
    for (const [k, v] of Object.entries(la.packages)) if (k !== '') assert.deepEqual(lb.packages[k], v, `${s.dir}: lock entry ${k} unchanged`);
    for (const k of Object.keys(lb.packages)) if (!(k in la.packages)) assert.ok(k === `node_modules/${s.pkg}` || k.startsWith(`node_modules/${s.pkg}/`), `${s.dir}: unexpected new lock entry ${k}`);
    assert.deepEqual({ ...lb.packages[''], dependencies: la.packages[''].dependencies }, la.packages[''], `${s.dir}: root entry differs only in dependencies`);
    assert.equal(Object.keys(lb.packages['']).length, Object.keys(la.packages['']).length);
    assert.ok(lb.packages[`node_modules/${s.pkg}`], `${s.dir}: the lock has the extra package`);
  }
});

test('the lockfile integrity of the extra package is the hash of the committed tarball', () => {
  for (const s of SPEC) {
    const l = json(join(EXAMPLES, s.dir, 'package-lock.json')).packages[`node_modules/${s.pkg}`];
    assert.equal(l.integrity, `sha512-${createHash('sha512').update(readFileSync(tgzOf(s))).digest('base64')}`, s.dir);
    assert.match(l.resolved, /^file:vendor\//);
  }
});

test('the readable source is what is inside the tarball (they cannot drift apart)', () => {
  for (const s of SPEC) {
    const fresh = mkdtempSync(join(tmpdir(), 'ex-fresh-')), shipped = mkdtempSync(join(tmpdir(), 'ex-ship-'));
    const tgz = packFixture(srcDir(s), fresh);
    execFileSync('tar', ['-xzf', tgz, '-C', fresh]);
    execFileSync('tar', ['-xzf', tgzOf(s), '-C', shipped]);
    const a = files(join(fresh, 'package')), b = files(join(shipped, 'package'));
    assert.deepEqual(b, a, `${s.dir}: same files`);
    for (const f of a) assert.equal(sha(join(shipped, 'package', f)), sha(join(fresh, 'package', f)), `${s.dir}: ${f}`);
  }
});

test('the extra packages are inert on a real machine: no writes, no processes, only reserved addresses', () => {
  const RESERVED = /^(192\.0\.2\.\d+|198\.51\.100\.\d+|203\.0\.113\.\d+|[\w.-]+\.invalid)$/;
  for (const s of SPEC) {
    for (const f of files(srcDir(s)).filter((x) => x.endsWith('.js'))) {
      const code = readFileSync(join(srcDir(s), f), 'utf8');
      const where = `${s.dir}/${relative(EXAMPLES, join(srcDir(s), f))}`;
      assert.doesNotMatch(code, /\b(writeFile|appendFile|rename|unlink|rmSync|rmdir|rm|mkdir|copyFile|createWriteStream|symlink|chmod)\w*\s*\(/, `${where}: writes to disk`);
      assert.doesNotMatch(code, /child_process|\bexec\w*\(|\bspawn\w*\(|\beval\(|new Function|process\.env\b(?!\.NODE_ENV)/, `${where}: runs a process, evals, or reads the environment`);
      for (const m of code.matchAll(/(?:host|lookup\()\s*[:(]?\s*['"]([^'"]+)['"]/g)) assert.match(m[1], RESERVED, `${where}: ${m[1]} is not a reserved address`);
    }
  }
});

test('only the squat example trips the typosquat rule (the other extra names are not lookalikes)', () => {
  for (const s of SPEC) {
    if (s.squat) assert.equal(findTyposquat(s.pkg)?.target, s.squat, s.dir);
    else assert.equal(findTyposquat(s.pkg), null, `${s.dir}: ${s.pkg} must not look like a popular package`);
  }
});

test('the install-script claim in the spec matches the package: only install-time examples declare one', () => {
  for (const s of SPEC) {
    const m = json(join(srcDir(s), 'package.json'));
    assert.equal(Boolean(m.scripts?.postinstall), s.installScript, `${s.dir}: postinstall declared?`);
    assert.deepEqual(Object.keys(m.scripts ?? {}).filter((k) => k !== 'postinstall'), [], `${s.dir}: no other scripts`);
    assert.equal(m.name, s.pkg);
  }
});

test('each README states the expected verdict for every run, how to run it, and not to install it for real', () => {
  for (const s of SPEC) {
    const r = readFileSync(join(EXAMPLES, s.dir, 'README.md'), 'utf8');
    for (const run of s.runs) assert.ok(r.includes(`taster check examples/${s.dir}${run.flags.map((f) => ` ${f}`).join('')}\``) && r.includes(run.outcome), `${s.dir}: README must show \`taster check examples/${s.dir} ${run.flags.join(' ')}\` -> ${run.outcome}`);
    assert.match(r, /Do not run `npm install`/i, `${s.dir}: warning`);
    assert.match(r, /extra-package|package-source/, `${s.dir}: points at the readable source`);
  }
});

test('examples/README.md lists every example with its outcome', () => {
  const r = readFileSync(join(EXAMPLES, 'README.md'), 'utf8');
  for (const s of SPEC) { assert.ok(r.includes(`examples/${s.dir}`) || r.includes(`\`${s.dir}\``), s.dir); assert.ok(r.includes(s.runs[0].outcome)); }
  assert.ok(r.includes('mandelbrot'));
});

test('codegen-demo has exactly one dependency, and its code generator works', async () => {
  const m = json(join(EXAMPLES, 'codegen-demo', 'package.json'));
  assert.deepEqual(Object.keys(m.dependencies), ['taster-codegen']);
  assert.equal(m.devDependencies, undefined);
  const { createRequire } = await import('node:module');
  const lib = createRequire(import.meta.url)(join(EXAMPLES, 'codegen-demo', 'package-source', 'index.js'));
  const out = lib.generateClass('Point', ['x', 'y']);
  assert.match(out, /class Point/);
  assert.match(out, /constructor\(x, y\)/);
  assert.doesNotThrow(() => new Function(out));       // the generated code is valid JavaScript
});
