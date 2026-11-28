// Pack a test fixture into a .tgz without running any of its scripts.
//
// Fixtures that need a dependency (to test "clean package, hostile dependency") keep it under
// <fixture>/bundled/<name>/. node_modules/ is gitignored, so we copy those into node_modules/ on a
// temporary copy of the fixture and let `npm pack` carry them inside the tarball (bundleDependencies).
// That keeps installs fully offline: no registry needed.
import { execFileSync } from 'node:child_process';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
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
  return packStaged(staging, destDir);
}

/**
 * Pack a package directory that is NOT one of our fixtures (a real sample). Unlike packFixture it does
 * no bundled/ handling: a sample may contain a folder with that name, and it is just a folder.
 * @param {string} dir      the package directory (the one holding package.json)
 * @param {string} destDir  where to put the .tgz
 * @returns {string} absolute path of the tarball
 */
export function packDirectory(dir, destDir) {
  const staging = mkdtempSync(join(tmpdir(), 'taster-pack-'));
  cpSync(dir, staging, { recursive: true });
  return packStaged(staging, destDir);
}

function packStaged(staging, destDir) {
  stripPackTimeHooks(staging);
  // `npm pack <dir>` runs the package's prepack/prepare/postpack scripts. We saw all three fire
  // (test/pack-fixture.test.js), and `--ignore-scripts` only stops prepack and postpack: `prepare` still
  // ran on npm 10.9.9. This is also how real malware directories become tarballs, and that must
  // never execute code on the host. So we remove those hooks from the staging copy AND pass the flag.
  const tgzName = execFileSync('npm', ['pack', staging, '--ignore-scripts', '--pack-destination', destDir, '--silent'], { encoding: 'utf8' }).trim();
  return join(destDir, tgzName);
}

// Pack-time hooks only matter when building a tarball from a directory (or installing from git). They are
// not part of the install-time scripts (preinstall/install/postinstall) that TASTER exists to trace, so
// those stay untouched.
const PACK_TIME_HOOKS = ['prepack', 'prepare', 'postpack', 'prepublish', 'prepublishOnly', 'publish', 'postpublish'];
function stripPackTimeHooks(dir) {
  const file = join(dir, 'package.json');
  const pkg = JSON.parse(readFileSync(file, 'utf8'));
  if (!pkg.scripts) return;
  for (const hook of PACK_TIME_HOOKS) delete pkg.scripts[hook];
  writeFileSync(file, JSON.stringify(pkg, null, 2));
}
