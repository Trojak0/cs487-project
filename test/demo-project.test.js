import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { demoProject } from '../scripts/demo-project.js';

test('demoProject packs a fixture into vendor/ and references it from package.json, running nothing', () => {
  const dir = demoProject('hello-pkg', join(mkdtempSync(join(tmpdir(), 'dp-')), 'p'));
  const pkg = JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8'));
  const tgz = readdirSync(join(dir, 'vendor'));
  assert.equal(tgz.length, 1);
  assert.equal(pkg.dependencies.dep, `file:vendor/${tgz[0]}`);
  assert.ok(!existsSync(join(dir, 'node_modules')), 'nothing was installed');
});
test('demoProject refuses a name that is not a fixture (no path tricks)', () => {
  for (const bad of ['../examples', 'nope', '', undefined, 'a/b']) assert.throws(() => demoProject(bad), /no such fixture/);
});
