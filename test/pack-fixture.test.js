// packFixture must build a tarball WITHOUT running the package's lifecycle scripts.
// Why it matters: the evaluation harness will pack real malware directories with the same code, and
// `npm pack <dir>` runs prepack/prepare/postpack unless told not to. On the host, that is code execution.
// Run with: npm test
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { packFixture } from '../src/install/pack-fixture.js';

const FIXTURES = join(dirname(fileURLToPath(import.meta.url)), 'fixtures');

test('packFixture does not run prepack/prepare/postpack', () => {
  const scratch = mkdtempSync(join(tmpdir(), 'taster-packtest-'));
  const marker = join(scratch, 'marker.txt');
  process.env.TASTER_PACK_MARKER = marker;
  try {
    const tgz = packFixture(join(FIXTURES, 'pack-marker'), scratch);
    assert.ok(existsSync(tgz), 'a tarball was still produced');
    const ran = existsSync(marker) ? readFileSync(marker, 'utf8').trim().split('\n') : [];
    assert.deepEqual(ran, [], `scripts ran during pack: ${ran.join(', ')}`);
  } finally {
    delete process.env.TASTER_PACK_MARKER;
  }
});

test('packFixture keeps install-time scripts in the tarball', () => {
  const scratch = mkdtempSync(join(tmpdir(), 'taster-packtest-'));
  const tgz = packFixture(join(FIXTURES, 'hostile-pkg'), scratch);
  const pkg = JSON.parse(execFileSync('tar', ['-xzOf', tgz, 'package/package.json'], { encoding: 'utf8' }));
  assert.ok(pkg.scripts?.postinstall, 'postinstall must survive packing: it is what we trace');
});

test('packFixture strips pack-time hooks but leaves install-time ones', () => {
  const scratch = mkdtempSync(join(tmpdir(), 'taster-packtest-'));
  const tgz = packFixture(join(FIXTURES, 'pack-marker'), scratch);
  const pkg = JSON.parse(execFileSync('tar', ['-xzOf', tgz, 'package/package.json'], { encoding: 'utf8' }));
  assert.deepEqual(Object.keys(pkg.scripts ?? {}), []);
});
