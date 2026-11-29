// Demo: the Mandelbrot project, plus one innocent-looking dependency whose OWN dependency is hostile.
//   npm run demo:check-hostile
//
// This is the event-stream pattern: you add a clean package; it pulls in a malicious one you never chose.
// We copy examples/mandelbrot to a scratch directory (the real example stays clean), pack the harmless
// simulation test/fixtures/dep-hostile-top into vendor/, add it to the lockfile WITHOUT running anything,
// then run `taster check` on the copy. Expected: RESULT: BLOCKED, findings blamed on taster-evil-dep.
import { execFileSync, spawnSync } from 'node:child_process';
import { cpSync, mkdirSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { packFixture } from '../install/pack-fixture.js';

const repo = fileURLToPath(new URL('../../', import.meta.url));
const scratch = mkdtempSync(join(tmpdir(), 'taster-demo-project-'));
const project = join(scratch, 'mandelbrot');

cpSync(join(repo, 'examples/mandelbrot'), project, {
  recursive: true,
  filter: (src) => !/[/\\](node_modules|dist)([/\\]|$)/.test(src),
});
const vendor = join(project, 'vendor');
mkdirSync(vendor);
const tgz = packFixture(join(repo, 'test/fixtures/dep-hostile-top'), vendor);

const npmCli = join(dirname(dirname(process.execPath)), 'lib/node_modules/npm/bin/npm-cli.js');
// --package-lock-only: record the new dependency in package.json and the lockfile. Nothing is installed or run.
execFileSync(process.execPath, [npmCli, 'install', '--package-lock-only', '--ignore-scripts', '--no-audit', '--no-fund', `./vendor/${basename(tgz)}`], { cwd: project, stdio: 'ignore' });

console.log(`Demo project: ${project}`);
console.log('It is the Mandelbrot project plus one extra dependency, "taster-clean-top", which looks clean');
console.log('but bundles a hostile dependency. Now running: taster check\n');
const r = spawnSync(process.execPath, [join(repo, 'src/cli/taster.js'), 'check', project], { stdio: 'inherit' });
process.exit(r.status ?? 3);
