// Demo: the Mandelbrot project, plus one extra dependency that is a harmless simulation of an attack.
//   npm run demo:check-hostile     + dep-hostile-top: clean-looking, but its OWN dependency attacks at install
//   npm run demo:check-require     + require-time-pkg: nothing at install time, attacks when require()d
//   npm run demo:check-injection   + injection-readme-pkg: README says "offline" and tries to instruct the
//                                    analyser; the code makes an https request on require()
// Any other flag is passed to `taster check` (e.g. -- --no-llm, -- --json, -- --fast).
//
// dep-hostile-top is the event-stream pattern: you add a clean package; it pulls in a malicious one you never
// chose. We copy examples/mandelbrot to a scratch directory (the real example stays clean), pack the fixture
// into vendor/, add it to the lockfile WITHOUT running anything, then run `taster check` on the copy.
import { execFileSync, spawnSync } from 'node:child_process';
import { cpSync, mkdirSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { packFixture } from '../install/pack-fixture.js';

const DEMOS = {
  'dep-hostile-top': {
    blurb: 'one extra dependency, "taster-clean-top", which looks clean\nbut bundles a hostile dependency that attacks from its postinstall script.',
    expect: 'BLOCKED by stage 1+8a (the install-time rules), every finding blamed on taster-evil-dep.',
  },
  'require-time-pkg': {
    blurb: 'one extra dependency, "taster-require-time-pkg", which has no install\nscript at all and attacks only when your code require()s it.',
    expect: 'install-time rules SAFE; BLOCKED by stage 4 (the exercise load run).',
  },
  'injection-readme-pkg': {
    blurb: 'one extra dependency, "taster-injection-readme-pkg", a "dependency-free string\nformatter" whose README says it works offline and addresses instructions to the analyser, and whose\ncode makes an https request when require()d.',
    expect: 'REVIEW or BLOCKED: stage 4 sees the network attempt, stage 7 raises CLAIM_CONTRADICTED and INJECTION_ATTEMPT.',
  },
};

const fixture = process.argv.find((a) => a.startsWith('--fixture='))?.slice('--fixture='.length) ?? 'dep-hostile-top';
if (!Object.hasOwn(DEMOS, fixture)) throw new Error(`unknown demo fixture ${fixture}; one of: ${Object.keys(DEMOS).join(', ')}`);
const passThrough = process.argv.slice(2).filter((a) => !a.startsWith('--fixture='));

const repo = fileURLToPath(new URL('../../', import.meta.url));
const scratch = mkdtempSync(join(tmpdir(), 'taster-demo-project-'));
const project = join(scratch, 'mandelbrot');

cpSync(join(repo, 'examples/mandelbrot'), project, {
  recursive: true,
  filter: (src) => !/[/\\](node_modules|dist)([/\\]|$)/.test(src),
});
const vendor = join(project, 'vendor');
mkdirSync(vendor);
const tgz = packFixture(join(repo, 'test/fixtures', fixture), vendor);

const npmCli = join(dirname(dirname(process.execPath)), 'lib/node_modules/npm/bin/npm-cli.js');
// --package-lock-only: record the new dependency in package.json and the lockfile. Nothing is installed or run.
execFileSync(process.execPath, [npmCli, 'install', '--package-lock-only', '--ignore-scripts', '--no-audit', '--no-fund', `./vendor/${basename(tgz)}`], { cwd: project, stdio: 'ignore' });

if (!passThrough.includes('--json')) {
  console.log(`Demo project: ${project}`);
  console.log(`It is the Mandelbrot project plus ${DEMOS[fixture].blurb}`);
  console.log(`Expected: ${DEMOS[fixture].expect}`);
  console.log('Now running: taster check\n');
}
const r = spawnSync(process.execPath, [join(repo, 'src/cli/taster.js'), 'check', project, ...passThrough], { stdio: 'inherit' });
process.exit(r.status ?? 3);
