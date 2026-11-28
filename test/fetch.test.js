// The fetcher turns a dataset ZIP into a tarball. Samples are hostile input: every way a ZIP can lie must
// become a recorded failure, never an escape from the scratch directory and never an exception that kills the run.
// Run with: npm test
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { cleanText, fetchAll, fetchSample, summarize, unsafeEntry } from '../src/eval/fetch.js';

const have = (cmd) => spawnSync('which', [cmd]).status === 0;
const scratch = () => mkdtempSync(join(tmpdir(), 'taster-fetchtest-'));

// Build a ZIP with Python's zipfile so we can write entries `zip` refuses to (../, absolute, symlinks).
// entries: [name, content, kind]  kind 'file' (default) or 'symlink' (content = link target)
function makeZip(entries) {
  const dir = scratch();
  const spec = join(dir, 'spec.json');
  writeFileSync(spec, JSON.stringify(entries));
  const py = `
import json, sys, zipfile
spec, out = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(out, 'w') as z:
    for name, content, kind in json.load(open(spec)):
        zi = zipfile.ZipInfo(name)
        zi.external_attr = (0o120777 if kind == 'symlink' else 0o100644) << 16
        z.writestr(zi, content)
`;
  const out = join(dir, 'sample.zip');
  execFileSync('python3', ['-I', '-c', py, spec, out]);
  return readFileSync(out);
}
const row = (name = 'good-pkg', version = '1.0.0') => ({ id: `npm:${name}@${version}`, name, version, subtype: 'malicious_intent', zipPath: 'x.zip', gitBlob: 'a'.repeat(40) });
const PKG = (extra = {}) => JSON.stringify({ name: 'good-pkg', version: '1.0.0', ...extra });
const GOOD = [
  ['tmp/tmpabc/good-pkg/package/package.json', PKG({ scripts: { postinstall: 'node p.js', test: 'echo' } }), 'file'],
  ['tmp/tmpabc/good-pkg/package/index.js', 'module.exports = 1', 'file'],
  ['tmp/tmpabc/good-pkg/package_info-good-pkg-1.0.0.json', '{}', 'file'],
];
const run = (entries, opts = {}, r = row()) => fetchSample(r, { readZip: () => makeZip(entries), workDir: scratch(), ...opts });

test('unsafeEntry flags absolute paths, .. segments, backslashes; accepts normal paths', () => {
  assert.equal(unsafeEntry(['a/b/c.js', 'a/']), null);
  assert.equal(unsafeEntry(['a/../../etc/x']), 'a/../../etc/x');
  assert.equal(unsafeEntry(['/etc/passwd']), '/etc/passwd');
  assert.equal(unsafeEntry(['a\\..\\b']), 'a\\..\\b');
  assert.equal(unsafeEntry(['ok', '..']), '..');
});

test('a good sample becomes a tarball with hashes, and lifecycle flags come from package.json', () => {
  const r = run(GOOD);
  assert.equal(r.status, 'ok', r.reason);
  assert.ok(existsSync(r.tarball));
  assert.match(r.zipSha256, /^[0-9a-f]{64}$/);
  assert.match(r.tarballSha256, /^[0-9a-f]{64}$/);
  assert.deepEqual(r.lifecycle, { preinstall: false, install: false, postinstall: true });
  assert.equal(r.declaredName, 'good-pkg');
  assert.equal(r.nameMatches, true);
});

test('the inferred package name is checked against package.json', () => {
  const r = run(GOOD, {}, row('other-name'));
  assert.equal(r.status, 'ok');
  assert.equal(r.nameMatches, false);
});

test('path traversal in a ZIP is a recorded failure and writes nothing outside scratch', () => {
  const work = scratch();
  const marker = join(work, '..', 'taster-escaped.txt');
  const r = run([...GOOD, ['../taster-escaped.txt', 'pwned', 'file']], { workDir: work });
  assert.equal(r.status, 'fetch-failed');
  assert.equal(r.stage, 'unsafe-path');
  assert.equal(existsSync(marker), false);
});

test('an absolute path in a ZIP is refused', () => {
  const r = run([...GOOD, ['/tmp/taster-abs.txt', 'x', 'file']]);
  assert.equal(r.stage, 'unsafe-path');
});

test('a symlink in a sample is refused', () => {
  const r = run([...GOOD, ['tmp/tmpabc/good-pkg/package/link', '/etc/passwd', 'symlink']]);
  assert.equal(r.status, 'fetch-failed');
  assert.equal(r.stage, 'symlink');
});

test('a ZIP that expands past the size cap is refused before extraction', () => {
  const r = run([...GOOD, ['tmp/tmpabc/good-pkg/package/big.bin', 'A'.repeat(5000), 'file']], { maxBytes: 1000 });
  assert.equal(r.status, 'fetch-failed');
  assert.equal(r.stage, 'too-large');
});

test('no package/ directory is a recorded failure', () => {
  const r = run([['tmp/tmpabc/good-pkg/readme.txt', 'hi', 'file']]);
  assert.equal(r.status, 'fetch-failed');
  assert.equal(r.stage, 'no-package-dir');
});

test('two package/ directories is ambiguous, not a guess', () => {
  const r = run([...GOOD, ['tmp/tmpabc/other/package/package.json', PKG(), 'file']]);
  assert.equal(r.stage, 'ambiguous-package-dir');
});

test('invalid package.json is a recorded failure', () => {
  const r = run([['tmp/tmpabc/good-pkg/package/package.json', '{not json', 'file']]);
  assert.equal(r.stage, 'bad-package-json');
});

test('a corrupt ZIP is a recorded failure, not an exception', () => {
  const r = fetchSample(row(), { readZip: () => Buffer.from('definitely not a zip'), workDir: scratch() });
  assert.equal(r.status, 'fetch-failed');
});

test('a reader that throws is a recorded failure', () => {
  const r = fetchSample(row(), { readZip: () => { throw new Error('blob missing'); }, workDir: scratch() });
  assert.equal(r.status, 'fetch-failed');
  assert.equal(r.stage, 'read-zip');
});

test('a sample whose pack-time hook would run code does not run it on the host', () => {
  const work = scratch();
  const marker = join(work, 'ran.txt');
  const hooks = { prepack: `touch ${marker}`, prepare: `touch ${marker}`, postpack: `touch ${marker}` };
  const r = run([['tmp/t/good-pkg/package/package.json', PKG({ scripts: { ...hooks, postinstall: 'node p.js' } }), 'file'], ['tmp/t/good-pkg/package/index.js', '1', 'file']], { workDir: work });
  assert.equal(r.status, 'ok', r.reason);
  assert.equal(existsSync(marker), false, 'a pack-time hook ran on the host');
  assert.equal(r.lifecycle.postinstall, true);
});

test('cleanText replaces control characters and bounds length', () => {
  assert.equal(cleanText('a\u001b[31mb\nc\u0000d'), 'a?[31mb?c?d');
  assert.equal(cleanText('x'.repeat(500)).length, 200);
});

test('a hostile entry name stays readable in the failure record with no raw control characters', () => {
  // unzip -Z1 already prints control characters as ^X, and cleanText is the second layer behind it.
  const r = run([...GOOD, ['../evil\u001b[31mRED.txt', 'x', 'file']]);
  assert.equal(r.stage, 'unsafe-path');
  assert.match(r.reason, /evil.*RED/);
  assert.doesNotMatch(JSON.stringify(r), /\\u00[01][0-9a-f]/);
  assert.doesNotMatch(r.reason, /[\x00-\x1f]/);
});

test('an encrypted ZIP, the way the dataset ships them, extracts with the dataset password', { skip: !have('zip') }, () => {
  const dir = scratch();
  const pkgDir = join(dir, 'tmp', 'a', 'good-pkg', 'package');
  execFileSync('mkdir', ['-p', pkgDir]);
  writeFileSync(join(pkgDir, 'package.json'), PKG({ scripts: { install: 'node i.js' } }));
  writeFileSync(join(pkgDir, 'index.js'), '1');
  execFileSync('zip', ['-q', '-r', '-P', 'infected', 'enc.zip', 'tmp'], { cwd: dir });
  const r = fetchSample(row(), { readZip: () => readFileSync(join(dir, 'enc.zip')), workDir: scratch() });
  assert.equal(r.status, 'ok', r.reason);
  assert.equal(r.lifecycle.install, true);
});

test('fetchAll reads ZIPs from a dataset clone at the pinned commit and summarizes', () => {
  const repo = scratch();
  const git = (...a) => execFileSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@example.invalid', ...a], { encoding: 'utf8' });
  git('init', '-q');
  const zipPath = 'samples/npm/malicious_intent/good-pkg/1.0.0/2025-01-01-good-pkg-v1.0.0.zip';
  execFileSync('mkdir', ['-p', join(repo, 'samples/npm/malicious_intent/good-pkg/1.0.0')]);
  writeFileSync(join(repo, zipPath), makeZip(GOOD));
  git('add', '-A');
  git('commit', '-q', '-m', 'dataset');
  const commit = git('rev-parse', 'HEAD').trim();
  const draw = { seed: 's', datasetCommit: commit, samples: [{ ...row(), zipPath, label: 'malicious' }, { ...row('missing', '9.9.9'), zipPath: 'nope.zip', label: 'malicious' }] };
  const out = scratch();
  const results = fetchAll(draw, { dataset: repo, out });
  assert.deepEqual(results.map((r) => r.status), ['ok', 'fetch-failed']);
  assert.equal(results[1].stage, 'read-zip');
  assert.deepEqual(summarize(results), { total: 2, ok: 1, failed: 1, failedByStage: { 'read-zip': 1 }, declaresInstallScript: 1, nameMismatch: [] });
  assert.ok(existsSync(join(out, 'fetched.json')));
  assert.throws(() => fetchAll({ ...draw, datasetCommit: 'f'.repeat(40) }, { dataset: repo, out }), /pinned to/);
});

test('a package/ directory buried under a deep temp path (macOS /var/folders/...) is still found', () => {
  // Real dataset layout: var/folders/<2>/<id>/T/tmp<x>/package/package.json, so package/ sits 7 levels down.
  const deep = 'var/folders/rs/52vst_5924nc0zz5ccww9tl80000gp/T/tmpabc';
  const r = run([[`${deep}/package/package.json`, PKG(), 'file'], [`${deep}/package/index.js`, '1', 'file'], [`${deep}/package_info-good-pkg-1.0.0.json`, '{}', 'file']]);
  assert.equal(r.status, 'ok', r.reason);
});

test('fetching the same sample twice into the same scratch directory works (reruns must not hang or mix files)', () => {
  const workDir = scratch();
  const first = run(GOOD, { workDir });
  const second = run(GOOD, { workDir });
  assert.equal(first.status, 'ok', first.reason);
  assert.equal(second.status, 'ok', second.reason);
  assert.equal(second.zipSha256, first.zipSha256);
});

test('a rerun does not leak files from an earlier extraction into the new tarball', () => {
  const workDir = scratch();
  run([...GOOD, ['tmp/tmpabc/good-pkg/package/stale.js', 'old', 'file']], { workDir });
  const second = run(GOOD, { workDir });
  assert.equal(second.status, 'ok', second.reason);
  const files = execFileSync('tar', ['-tzf', second.tarball], { encoding: 'utf8' });
  assert.doesNotMatch(files, /stale\.js/);
  assert.match(files, /index\.js/);
});
