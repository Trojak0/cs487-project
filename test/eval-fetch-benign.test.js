// Benign fetch: download each pinned tarball (no install, no scripts), verify it against the pinned sha512, and
// describe it the way the malicious fetch does so eval:run and the summary work unchanged. The network is injected.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { copyFileSync, existsSync, mkdirSync, readdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test, { after } from 'node:test';
import { summarize } from '../src/eval/fetch.js';
import { assertBenignDraw, fetchBenignAll, fetchBenignSample, npmPack, parseFetchBenignArgs } from '../src/eval/fetch-benign.js';

const root = mkdtempSync(join(tmpdir(), 'taster-fetch-benign-test-'));
after(() => rmSync(root, { recursive: true, force: true }));
let n = 0;
const fresh = () => { const d = join(root, `t${n++}`); mkdirSync(d, { recursive: true }); return d; };

// A real .tgz holding package/package.json (raw string allowed, to make broken ones).
function makeTgz(pkg) {
  const d = fresh();
  mkdirSync(join(d, 'package'));
  if (pkg !== null) writeFileSync(join(d, 'package', 'package.json'), typeof pkg === 'string' ? pkg : JSON.stringify(pkg));
  else writeFileSync(join(d, 'package', 'index.js'), '');
  const file = join(d, 'x.tgz');
  execFileSync('tar', ['-czf', file, '-C', d, 'package']);
  return file;
}
const sri = (file) => `sha512-${createHash('sha512').update(readFileSync(file)).digest('base64')}`;
const sha256 = (file) => createHash('sha256').update(readFileSync(file)).digest('hex');

const rowFor = (tgz, o = {}) => ({ id: 'npm:left-pad@1.3.0', ecosystem: 'npm', label: 'benign', subtype: 'popular_no_script', name: 'left-pad', version: '1.3.0', integrity: sri(tgz), declaresInstallScript: false, source: 'npm-popular', ...o });
// A fake `pack`: copies a prepared tarball into the directory it is given, as npm would.
const packOf = (tgz, calls = []) => (spec, dest) => { calls.push({ spec, dest }); mkdirSync(dest, { recursive: true }); const f = join(dest, 'pkg.tgz'); copyFileSync(tgz, f); return f; };
const run = (row, pack, o = {}) => fetchBenignSample(row, { pack, workDir: fresh(), ...o });

// ---- one sample --------------------------------------------------------------------------------------------------
test('a good download is ok, with the tarball, its sha256, and what the tarball itself says', () => {
  const tgz = makeTgz({ name: 'left-pad', version: '1.3.0', scripts: { test: 'mocha' } });
  const r = run(rowFor(tgz), packOf(tgz));
  assert.equal(r.status, 'ok');
  assert.equal(r.id, 'npm:left-pad@1.3.0');
  assert.ok(existsSync(r.tarball));
  assert.equal(r.tarballSha256, sha256(r.tarball));
  assert.deepEqual(r.lifecycle, { preinstall: false, install: false, postinstall: false });
  assert.equal(r.declaredName, 'left-pad');
  assert.equal(r.nameMatches, true);
  assert.equal(r.registryLifecycleMatches, true);
});

test('pack is asked for exactly name@version, into a directory named by a hash, never by the package name', () => {
  const tgz = makeTgz({ name: '@scope/pkg', version: '2.0.0' });
  const calls = [];
  const wd = fresh();
  fetchBenignSample(rowFor(tgz, { id: 'npm:@scope/pkg@2.0.0', name: '@scope/pkg', version: '2.0.0' }), { pack: packOf(tgz, calls), workDir: wd });
  assert.equal(calls.length, 1);
  assert.equal(calls[0].spec, '@scope/pkg@2.0.0');
  assert.ok(calls[0].dest.startsWith(wd));
  assert.ok(!calls[0].dest.includes('scope') && !calls[0].dest.includes('pkg@'), calls[0].dest);
});

test('a hash that is not the pinned one is fetch-failed at stage integrity, with no tarball handed on', () => {
  const tgz = makeTgz({ name: 'left-pad', version: '1.3.0' });
  const other = makeTgz({ name: 'left-pad', version: '1.3.0', scripts: { postinstall: 'x' } });
  const r = run(rowFor(tgz), packOf(other));
  assert.equal(r.status, 'fetch-failed');
  assert.equal(r.stage, 'integrity');
  assert.match(r.reason, /integrity/);
  assert.equal(r.tarball, undefined);
});

test('a tarball over the size cap is refused (too-large)', () => {
  const tgz = makeTgz({ name: 'left-pad', version: '1.3.0' });
  const r = run(rowFor(tgz), packOf(tgz), { maxBytes: 10 });
  assert.equal(r.status, 'fetch-failed');
  assert.equal(r.stage, 'too-large');
});

test('a name or version that could steer npm is refused before pack is called (stage argv)', () => {
  const tgz = makeTgz({ name: 'x', version: '1.0.0' });
  for (const o of [{ name: '--foo' }, { name: 'a b' }, { name: '../x' }, { name: 'x;rm' }, { version: '1.0.0 --x' }, { version: 'latest' }, { version: '' }, { name: 42 }]) {
    const calls = [];
    const r = run(rowFor(tgz, o), packOf(tgz, calls));
    assert.equal(r.status, 'fetch-failed', JSON.stringify(o));
    assert.equal(r.stage, 'argv', JSON.stringify(o));
    assert.equal(calls.length, 0, 'pack must not run');
  }
});

test('pack failing (an Error, a bare string, or no file) is stage pack, and the reason is cleaned', () => {
  const tgz = makeTgz({ name: 'left-pad', version: '1.3.0' });
  const boom = run(rowFor(tgz), () => { throw new Error('npm error\u001b[2J 404 not found'); });
  assert.equal(boom.stage, 'pack');
  assert.ok(!/\u001b/.test(boom.reason), 'escape characters are removed');
  assert.equal(run(rowFor(tgz), () => { throw 'plain string'; }).stage, 'pack');
  assert.equal(run(rowFor(tgz), (spec, dest) => join(dest, 'missing.tgz')).stage, 'pack');
});

test('a tarball with no package.json, or a broken one, is stage bad-package-json', () => {
  for (const pkg of [null, '{not json', '[]', '"str"']) {
    const tgz = makeTgz(pkg);
    const r = run(rowFor(tgz), packOf(tgz));
    assert.equal(r.status, 'fetch-failed', String(pkg));
    assert.equal(r.stage, 'bad-package-json', String(pkg));
  }
});

test('lifecycle comes from the tarball (non-empty strings only), and a disagreement with the registry is recorded, not failed', () => {
  const tgz = makeTgz({ name: 'left-pad', version: '1.3.0', scripts: { postinstall: 'node x.js', install: '', preinstall: '   ' } });
  const r = run(rowFor(tgz, { declaresInstallScript: false }), packOf(tgz));
  assert.equal(r.status, 'ok');
  assert.deepEqual(r.lifecycle, { preinstall: false, install: false, postinstall: true });
  assert.equal(r.registryLifecycleMatches, false, 'registry said no script, the tarball has one');
  const quiet = makeTgz({ name: 'left-pad', version: '1.3.0', scripts: { install: '' } });
  const q = run(rowFor(quiet, { declaresInstallScript: true }), packOf(quiet));
  assert.equal(q.registryLifecycleMatches, false, 'registry said script, the tarball has none');
});

test('the name inside the tarball is checked and escaped', () => {
  const tgz = makeTgz({ name: 'other\u001b[2Jname', version: '1.3.0' });
  const r = run(rowFor(tgz), packOf(tgz));
  assert.equal(r.nameMatches, false);
  assert.ok(!/\u001b/.test(r.declaredName));
  const noName = makeTgz({ version: '1.3.0' });
  const q = run(rowFor(noName), packOf(noName));
  assert.equal(q.declaredName, null);
  assert.equal(q.nameMatches, false);
});

test('a download whose bytes differ from the pin only at the very end is still refused', () => {
  const tgz = makeTgz({ name: 'left-pad', version: '1.3.0' });
  const real = sri(tgz);
  const tampered = `${real.slice(0, -6)}${real.slice(-6) === 'AAAA==' ? 'BBBB==' : 'AAAA=='}`;
  const r = run(rowFor(tgz, { integrity: tampered }), packOf(tgz));
  assert.equal(r.stage, 'integrity');
});

test('each install script is read from its own field: only preinstall, only install, only postinstall', () => {
  for (const k of ['preinstall', 'install', 'postinstall']) {
    const tgz = makeTgz({ name: 'left-pad', version: '1.3.0', scripts: { [k]: 'node x.js' } });
    const want = { preinstall: false, install: false, postinstall: false, [k]: true };
    assert.deepEqual(run(rowFor(tgz, { declaresInstallScript: true }), packOf(tgz)).lifecycle, want, k);
  }
});

test('a re-run starts clean: the directory a package is packed into holds nothing from before', () => {
  const tgz = makeTgz({ name: 'left-pad', version: '1.3.0' });
  const wd = fresh();
  fetchBenignSample(rowFor(tgz), { pack: packOf(tgz), workDir: wd });
  let leftover = null;
  fetchBenignSample(rowFor(tgz), { pack: (spec, dest) => { leftover = existsSync(dest) ? readdirSync(dest) : []; return packOf(tgz)(spec, dest); }, workDir: wd });
  assert.deepEqual(leftover, []);
});

test('something unexpected (pack hands back a directory) is recorded as fetch-failed, never thrown', () => {
  const tgz = makeTgz({ name: 'left-pad', version: '1.3.0' });
  const r = run(rowFor(tgz), () => fresh());
  assert.equal(r.status, 'fetch-failed');
  assert.equal(r.stage, 'unexpected');
});

test('fetchBenignAll refuses a draw that is not a benign one before it creates anything', () => {
  const out = join(fresh(), 'never');
  assert.throws(() => fetchBenignAll({ algorithm: 'select-v1', samples: [] }, { out, pack: () => { throw new Error('no'); } }), /select-benign-v1/);
  assert.equal(existsSync(out), false);
});

// ---- many --------------------------------------------------------------------------------------------------------
test('fetchBenignAll: draw order, label and subtype carried, one failure does not stop the rest, fetched.json written', () => {
  const a = makeTgz({ name: 'a', version: '1.0.0' });
  const b = makeTgz({ name: 'b', version: '1.0.0', scripts: { install: 'node-gyp rebuild' } });
  const c = makeTgz({ name: 'c', version: '1.0.0' });
  const draw = { algorithm: 'select-benign-v1', seed: 'sd', datasetCommit: 'f'.repeat(64), samples: [
    rowFor(a, { id: 'npm:a@1.0.0', name: 'a', version: '1.0.0' }),
    rowFor(b, { id: 'npm:b@1.0.0', name: 'b', version: '1.0.0', declaresInstallScript: true, subtype: 'popular_install_script' }),
    rowFor(c, { id: 'npm:c@1.0.0', name: 'c', version: '1.0.0', integrity: `sha512-${'B'.repeat(86)}==` }),
  ] };
  const tars = { 'a@1.0.0': a, 'b@1.0.0': b, 'c@1.0.0': c };
  const out = fresh();
  const results = fetchBenignAll(draw, { out, pack: (spec, dest) => packOf(tars[spec])(spec, dest) });
  assert.deepEqual(results.map((r) => [r.id, r.status, r.label, r.subtype]), [
    ['npm:a@1.0.0', 'ok', 'benign', 'popular_no_script'],
    ['npm:b@1.0.0', 'ok', 'benign', 'popular_install_script'],
    ['npm:c@1.0.0', 'fetch-failed', 'benign', 'popular_no_script'],
  ]);
  const file = JSON.parse(readFileSync(join(out, 'fetched.json'), 'utf8'));
  assert.deepEqual(file.draw, { seed: 'sd', datasetCommit: 'f'.repeat(64) });
  assert.deepEqual(file.results, JSON.parse(JSON.stringify(results)));
});

test('the malicious summary works on benign results unchanged', () => {
  const a = makeTgz({ name: 'a', version: '1.0.0', scripts: { postinstall: 'x' } });
  const results = [run(rowFor(a, { id: 'npm:a@1.0.0', name: 'a', version: '1.0.0', declaresInstallScript: true }), packOf(a))];
  const s = summarize(results);
  assert.equal(s.ok, 1);
  assert.equal(s.declaresInstallScript, 1);
});

test('only a benign draw is accepted (so it cannot be pointed at the malicious one)', () => {
  assert.doesNotThrow(() => assertBenignDraw({ algorithm: 'select-benign-v1', samples: [] }));
  assert.throws(() => assertBenignDraw({ algorithm: 'select-v1', samples: [] }), /select-benign-v1/);
  assert.throws(() => assertBenignDraw({ algorithm: 'select-benign-v1' }), /samples/);
  assert.throws(() => assertBenignDraw(null), /draw/);
});

// ---- the real npm call, with the process runner injected ---------------------------------------------------------
test('npmPack: no shell, scripts off, registry pinned, destination given, json read for the file name', () => {
  const seen = [];
  const exec = (cmd, args, opts) => { seen.push({ cmd, args, opts }); return JSON.stringify([{ filename: 'swc-core-1.16.22.tgz' }]); };
  const dest = fresh();
  writeFileSync(join(dest, 'swc-core-1.16.22.tgz'), 'x');
  const file = npmPack('@swc/core@1.16.22', dest, { exec });
  assert.equal(file, join(dest, 'swc-core-1.16.22.tgz'));
  assert.equal(seen[0].cmd, 'npm');
  assert.ok(Array.isArray(seen[0].args));
  for (const a of ['pack', '@swc/core@1.16.22', '--ignore-scripts', '--json', '--registry=https://registry.npmjs.org', `--pack-destination=${dest}`]) assert.ok(seen[0].args.includes(a), a);
  assert.ok(!seen[0].opts?.shell, 'never a shell');
});

test('npmPack refuses output it cannot trust: bad json, no entry, a file name with a path in it', () => {
  const dest = fresh();
  const via = (out) => () => npmPack('x@1.0.0', dest, { exec: () => out });
  assert.throws(via('not json'));
  assert.throws(via('[]'));
  assert.throws(via(JSON.stringify([{}])), /file name/);
  assert.throws(via(JSON.stringify([{ filename: 5 }])), /file name/);
  assert.throws(via(JSON.stringify([{ filename: '' }])), /file name/);
  assert.throws(via(JSON.stringify([{ filename: '..\\x.tgz' }])), /file name/);
  assert.throws(via(JSON.stringify({ 0: { filename: 'a.tgz' } })), /file name/);
  assert.throws(via(JSON.stringify([{ filename: '../escape.tgz' }])), /file name/);
  assert.throws(via(JSON.stringify([{ filename: '/etc/passwd' }])), /file name/);
});

// ---- command line ------------------------------------------------------------------------------------------------
test('arguments: --out is required, --draw has a default, anything else is an error', () => {
  assert.deepEqual(parseFetchBenignArgs(['--out=/tmp/x']), { out: '/tmp/x', draw: 'datasets/benign-draw.json' });
  assert.deepEqual(parseFetchBenignArgs(['--out=/tmp/x', '--draw=d.json']), { out: '/tmp/x', draw: 'd.json' });
  assert.throws(() => parseFetchBenignArgs([]), /--out/);
  assert.throws(() => parseFetchBenignArgs(['--out=']), /--out/);
  assert.throws(() => parseFetchBenignArgs(['--out=/x', '--bogus']), /unknown option --bogus/);
});
