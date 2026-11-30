// One definition of "a package name safe to turn into a path", shared by the claims stage and the exercise run.
// Names come from the package's own manifest, so they are attacker text. Known 3a weakness fixed here: the old
// check in claims.js was lowercase-only, so legacy names such as JSONStream silently fell back to the install
// directory (wrong files bundled, no error).
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { packageDirOf } from '../src/claims/claims.js';
import { isPackageName } from '../src/install/package-name.js';

test('ordinary, scoped and legacy-uppercase names are accepted', () => {
  for (const n of ['left-pad', 'a', '@scope/pkg', '@a-b/c.d', 'lodash.merge', 'JSONStream', 'Base64', 'node-v8~x', '@Scope/Mixed'])
    assert.equal(isPackageName(n), true, n);
});

test('anything that could leave node_modules or confuse a path is refused', () => {
  const bad = ['', '.', '..', '../x', '../../etc/passwd', 'a/../b', 'a/b', '@scope', '@scope/', '@/x', '@scope/a/b', '/abs',
    'a\\b', 'a\0b', '.hidden', '_private', '@scope/.x', '@scope/..', 'a b', 'a\nb', 'x'.repeat(215), '@s/' + 'x'.repeat(215),
    ' lead', 'trail ', 'a:b', 'a%2e%2e', 'node_modules', 'favicon.ico'];
  for (const n of bad) assert.equal(isPackageName(n), false, JSON.stringify(n));
  for (const n of [null, undefined, 42, {}, [], ['a']]) assert.equal(isPackageName(n), false, String(n));
});

test('packageDirOf finds a legacy uppercase package instead of silently using the install dir', () => {
  const installDir = mkdtempSync(join(tmpdir(), 'taster-pkgdir-'));
  const dir = join(installDir, 'node_modules', 'JSONStream');
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, 'package.json'), '{"name":"JSONStream","version":"1.0.0"}');
  assert.equal(packageDirOf({ installDir, manifest: { name: 'JSONStream' } }), dir);
});

test('packageDirOf still falls back for a name that walks out', () => {
  const installDir = mkdtempSync(join(tmpdir(), 'taster-pkgdir-'));
  assert.equal(packageDirOf({ installDir, manifest: { name: '../../x' } }), installDir);
});

test('packageDirOf does not rely on the path check alone: a name with a nested path is refused even if the files exist', () => {
  // "a/b" is not a package name, but node_modules/a/b/package.json is a perfectly safe path. Only the name
  // validator rejects it, so this proves the validator is really wired in.
  const installDir = mkdtempSync(join(tmpdir(), 'taster-pkgdir-'));
  const dir = join(installDir, 'node_modules', 'a', 'b');
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, 'package.json'), '{"name":"a/b"}');
  assert.equal(packageDirOf({ installDir, manifest: { name: 'a/b' } }), installDir);
});
