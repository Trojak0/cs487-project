// Pack a test fixture into a .tgz without running any of its scripts.
//
// Fixtures that need a dependency (to test "clean package, hostile dependency") keep it under
// <fixture>/bundled/<name>/. node_modules/ is gitignored, so we copy those into node_modules/ on a
// temporary copy of the fixture and let `npm pack` carry them inside the tarball (bundleDependencies).
// That keeps installs fully offline: no registry needed.
import { execFileSync } from 'node:child_process';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

/**
 * @param {string} fixtureDir  absolute path of the fixture folder
 * @param {string} destDir     where to put the .tgz
 * @returns {string} absolute path of the tarball
 */
export function packFixture(fixtureDir, destDir) {
  const staging = mkdtempSync(join(tmpdir(), 'taster-fixture-'));
  cpSync(fixtureDir, staging, { recursive: true });
  const bundled = join(staging, 'bundled');
  if (existsSync(bundled)) {
    mkdirSync(join(staging, 'node_modules'), { recursive: true });
    for (const name of readdirSync(bundled)) cpSync(join(bundled, name), join(staging, 'node_modules', name), { recursive: true });
  }
  // `npm pack` only builds the tarball; the package's scripts are NOT run here.
  const tgzName = execFileSync('npm', ['pack', staging, '--pack-destination', destDir, '--silent'], { encoding: 'utf8' }).trim();
  return join(destDir, tgzName);
}
