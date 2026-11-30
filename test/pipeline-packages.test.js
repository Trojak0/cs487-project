// The pipeline's package bookkeeping: which packages the install left, which are direct dependencies, and
// which install scripts belong to which package. All of it reads attacker-controlled text (names, manifests,
// trace origins), so every check is exact and nothing here ever executes anything.
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test, { after } from 'node:test';
import { directDependencies, filterEvidence, listPackages, ownScripts, scriptNamesOf } from '../src/pipeline/packages.js';

const scratch = mkdtempSync(join(tmpdir(), 'taster-pkgs-'));
after(() => rmSync(scratch, { recursive: true, force: true }));
let n = 0;
/** An install directory whose node_modules holds the given packages: { 'a': {version}, 'a/node_modules/b': {...} }.
 *  A value of null makes a directory with no package.json; a string is written as the raw file text. */
function tree(spec) {
  const installDir = mkdtempSync(join(scratch, `t${++n}-`));
  for (const [path, manifest] of Object.entries(spec)) {
    const dir = join(installDir, 'node_modules', path);
    mkdirSync(dir, { recursive: true });
    if (manifest === null) continue;
    writeFileSync(join(dir, 'package.json'), typeof manifest === 'string' ? manifest : JSON.stringify(manifest));
  }
  return installDir;
}
const ids = (list) => list.map((p) => `${p.name}@${p.version}`);

test('listPackages: top-level, scoped and nested packages, sorted by name then version', () => {
  const dir = tree({
    zed: { name: 'zed', version: '1.0.0' },
    '@scope/pkg': { name: '@scope/pkg', version: '2.0.0' },
    'zed/node_modules/inner': { name: 'inner', version: '3.0.0' },
    alpha: { name: 'alpha', version: '1.0.0' },
    'alpha/node_modules/@deep/scoped': { name: '@deep/scoped', version: '4.0.0' },
  });
  assert.deepEqual(ids(listPackages(dir)), ['@deep/scoped@4.0.0', '@scope/pkg@2.0.0', 'alpha@1.0.0', 'inner@3.0.0', 'zed@1.0.0']);
});

test('listPackages: topLevel is true only for node_modules/<name> and node_modules/@scope/<name>', () => {
  const dir = tree({ a: { version: '1.0.0' }, '@s/b': { version: '1.0.0' }, 'a/node_modules/c': { version: '1.0.0' } });
  const top = Object.fromEntries(listPackages(dir).map((p) => [p.name, p.topLevel]));
  assert.deepEqual(top, { '@s/b': true, a: true, c: false });
});

test('listPackages: identical name@version copies are one entry with every path; other versions stay apart', () => {
  const dir = tree({
    a: { name: 'a', version: '1.0.0' },
    'a/node_modules/dup': { name: 'dup', version: '1.0.0' },
    b: { name: 'b', version: '1.0.0' },
    'b/node_modules/dup': { name: 'dup', version: '1.0.0' },
    'b/node_modules/other': { name: 'other', version: '1.0.0' },
    'a/node_modules/other': { name: 'other', version: '2.0.0' },
  });
  const list = listPackages(dir);
  const dup = list.filter((p) => p.name === 'dup');
  assert.equal(dup.length, 1);
  assert.deepEqual([...dup[0].paths].sort(), ['node_modules/a/node_modules/dup', 'node_modules/b/node_modules/dup']);
  assert.deepEqual(ids(list.filter((p) => p.name === 'other')), ['other@1.0.0', 'other@2.0.0']);
});

test('listPackages: a directory with no readable manifest is STILL a package, flagged, so it cannot vanish from later stages', () => {
  // An install script can delete or garble its own package.json afterwards; require('<dir>') still loads index.js.
  for (const [label, content] of [['missing', null], ['bad json', '{nope'], ['array', '[1]'], ['null', 'null'], ['number', '7'], ['string', '"x"']]) {
    const dir = tree({ ghost: content });
    const [p] = listPackages(dir);
    assert.ok(p, `${label}: listed`);
    assert.equal(p.name, 'ghost', label);
    assert.equal(p.version, '0.0.0', label);
    assert.deepEqual(p.manifest, {}, label);
    assert.match(p.manifestError, /missing or unreadable/, label);
  }
  const ok = listPackages(tree({ fine: { name: 'fine', version: '1.0.0' } }))[0];
  assert.equal(ok.manifestError, null);
});

test('listPackages: packages nested under a manifest-less package are still found', () => {
  const dir = tree({ ghost: null, 'ghost/node_modules/hidden': { name: 'hidden', version: '1.0.0' } });
  assert.deepEqual(ids(listPackages(dir)), ['ghost@0.0.0', 'hidden@1.0.0']);
});

test('listPackages: the name is the directory npm installed it under, not the manifest\'s claim', () => {
  const [p] = listPackages(tree({ real: { name: 'liar', version: '1.0.0' } }));
  assert.equal(p.name, 'real');
  assert.equal(p.manifest.name, 'liar');
});

test('listPackages: a version that is not a string becomes 0.0.0; dot-directories and plain files are not packages', () => {
  const dir = tree({ a: { name: 'a', version: 7 }, '.bin': { name: 'x', version: '1.0.0' } });
  writeFileSync(join(dir, 'node_modules', 'afile'), 'x');
  assert.deepEqual(ids(listPackages(dir)), ['a@0.0.0']);
});

test('listPackages: a symlink is not followed (no loops, no escaping the install directory)', () => {
  const dir = tree({ a: { name: 'a', version: '1.0.0' } });
  symlinkSync('..', join(dir, 'node_modules', 'a', 'loop')); // not under node_modules, never visited anyway
  symlinkSync(join(dir, 'node_modules'), join(dir, 'node_modules', 'a', 'node_modules')); // a loop where it would be visited
  symlinkSync(scratch, join(dir, 'node_modules', 'escape'));
  assert.deepEqual(ids(listPackages(dir)), ['a@1.0.0']);
});

test('listPackages: no node_modules, or an unreadable one, is an empty list, not a throw', () => {
  assert.deepEqual(listPackages(mkdtempSync(join(scratch, 'empty-'))), []);
  assert.deepEqual(listPackages(join(scratch, 'does-not-exist')), []);
});

test('directDependencies: the group each name came from; the first group wins; hostile names are only compared', () => {
  const m = directDependencies(JSON.parse('{"dependencies":{"a":"1","__proto__":"x"},"optionalDependencies":{"b":"1","a":"2"},"devDependencies":{"c":"1","b":"2"}}'));
  assert.equal(m.get('a'), 'dependencies');
  assert.equal(m.get('b'), 'optionalDependencies');
  assert.equal(m.get('c'), 'devDependencies');
  assert.equal(m.get('__proto__'), 'dependencies');
  assert.equal(m.size, 4);
});

test('directDependencies: a missing, null or wrongly typed manifest or group gives an empty map, not a throw', () => {
  for (const m of [undefined, null, 'x', 7, [], {}, { dependencies: null }, { dependencies: 'x' }, { dependencies: ['a'] }, { devDependencies: 5 }]) {
    assert.doesNotThrow(() => directDependencies(m));
  }
  assert.equal(directDependencies(undefined).size, 0);
  assert.equal(directDependencies({ dependencies: 'a' }).size, 0);
  assert.equal(directDependencies({ dependencies: ['a', 'b'] }).size, 0, 'an array is not a dependency map (its keys would be "0", "1")');
  assert.equal(directDependencies({ dependencies: { a: '1' }, devDependencies: ['x'] }).size, 1);
});

test('scriptNamesOf: the install name and the manifest name (they differ for an alias), once each', () => {
  assert.deepEqual(scriptNamesOf({ name: 'dep', manifest: { name: 'real-name' } }), ['dep', 'real-name']);
  assert.deepEqual(scriptNamesOf({ name: 'same', manifest: { name: 'same' } }), ['same']);
  assert.deepEqual(scriptNamesOf({ name: 'dep', manifest: { name: 42 } }), ['dep']);
  assert.deepEqual(scriptNamesOf({ name: 'dep', manifest: {} }), ['dep']);
  assert.deepEqual(scriptNamesOf({ name: 'dep' }), ['dep']);
});

test('ownScripts: an exact "lifecycle:<name>:" prefix, so "left" never matches "left-pad"', () => {
  const left = ownScripts('left');
  assert.equal(left('lifecycle:left:postinstall'), true);
  assert.equal(left('lifecycle:left:install'), true);
  assert.equal(left('lifecycle:left-pad:postinstall'), false);
  assert.equal(left('lifecycle:lef:postinstall'), false);
  assert.equal(left('lifecycle:xleft:postinstall'), false);
  assert.equal(left('left:postinstall'), false, 'needs the lifecycle: prefix');
  assert.equal(left('exercise:left'), false);
  assert.equal(left('npm'), false);
});

test('ownScripts: lifecycle:unknown belongs to nobody, not even a package called "unknown"', () => {
  assert.equal(ownScripts('unknown')('lifecycle:unknown'), false);
  assert.equal(ownScripts(['unknown', 'x'])('lifecycle:unknown'), false);
  assert.equal(ownScripts('unknown')('lifecycle:unknown:postinstall'), true, 'a real package named unknown still owns its own scripts');
});

test('ownScripts: scoped names, several names (an alias), and non-string origins', () => {
  const own = ownScripts(['dep', '@s/real']);
  assert.equal(own('lifecycle:dep:postinstall'), true);
  assert.equal(own('lifecycle:@s/real:install'), true);
  assert.equal(own('lifecycle:@s/rea:install'), false);
  for (const o of [undefined, null, 5, {}, ['lifecycle:dep:x']]) assert.equal(own(o), false);
  assert.equal(ownScripts([])('lifecycle:dep:postinstall'), false, 'no names, no scripts');
});

const evidence = () => ({
  source: 'install', traceScope: 'scripts',
  processes: [{ origin: 'lifecycle:a:postinstall', pid: 1 }, { origin: 'lifecycle:b:postinstall', pid: 2 }, { origin: 'lifecycle:unknown', pid: 3 }],
  files: [{ origin: 'lifecycle:a:postinstall', path: '/x' }, { origin: 'lifecycle:b:postinstall', path: '/y' }],
  network: [{ origin: 'lifecycle:b:postinstall', address: '192.0.2.1' }],
  dns: [{ origin: 'lifecycle:a:postinstall', name: 'x.invalid' }, { origin: 'npm', name: 'y.invalid' }],
  stats: { rawLines: 9, unparsedLines: 0, unparsedSamples: [], parsedEvents: 9, threadsFolded: 0, execFailures: 0 },
});

test('filterEvidence: keeps only entries whose origin passes, in all four lists; stats and the rest stay', () => {
  const ev = evidence();
  const out = filterEvidence(ev, ownScripts('a'));
  assert.deepEqual(out.processes.map((x) => x.pid), [1]);
  assert.deepEqual(out.files.map((x) => x.path), ['/x']);
  assert.deepEqual(out.network, []);
  assert.deepEqual(out.dns.map((x) => x.name), ['x.invalid']);
  assert.equal(out.source, 'install');
  assert.equal(out.traceScope, 'scripts');
  assert.deepEqual(out.stats, ev.stats);
});

test('filterEvidence: does not change its input; null in, null out; nothing matching gives empty lists', () => {
  const ev = evidence();
  const before = JSON.stringify(ev);
  filterEvidence(ev, ownScripts('a'));
  assert.equal(JSON.stringify(ev), before);
  assert.equal(filterEvidence(null, () => true), null);
  const none = filterEvidence(ev, () => false);
  assert.deepEqual([none.processes, none.files, none.network, none.dns], [[], [], [], []]);
});

test('filterEvidence: a package sees none of lifecycle:unknown or another package\'s scripts', () => {
  const out = filterEvidence(evidence(), ownScripts(['a', 'b']));
  assert.ok(out.processes.every((x) => x.origin !== 'lifecycle:unknown'));
  assert.deepEqual(out.processes.map((x) => x.pid), [1, 2]);
  assert.deepEqual(out.dns.map((x) => x.origin), ['lifecycle:a:postinstall']);
});
