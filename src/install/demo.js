// Demo: pack the harmless fixture, install it inside the sandbox, print the InstallResult.
//   npm run demo:install                  (traced)
//   npm run demo:install -- --no-trace    (untraced, to compare timing)
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { normalizeTrace } from '../trace/normalize.js';
import { renderReport } from '../trace/report.js';
import { installPackage } from './install.js';

const trace = !process.argv.includes('--no-trace');
const fixture = fileURLToPath(new URL('../../test/fixtures/hello-pkg', import.meta.url));
const packDir = mkdtempSync(join(tmpdir(), 'taster-pack-'));

// `npm pack` runs on the host and only builds a tarball; the package's scripts are NOT run here.
const tgzName = execFileSync('npm', ['pack', fixture, '--pack-destination', packDir, '--silent'], {
  encoding: 'utf8',
}).trim();

const result = await installPackage({ source: { kind: 'tarball', path: join(packDir, tgzName) }, trace });
console.log(JSON.stringify(result, null, 2));

if (result.trace) {
  // Stage 6: turn the raw strace log into structured evidence, then render it for a human.
  const workDir = dirname(result.installDir);
  const evidence = normalizeTrace(readFileSync(result.trace, 'utf8'), {
    lifecycle: result.lifecycle,
    workDir,
    installDir: result.installDir,
    nodePrefix: dirname(dirname(process.execPath)),
    source: 'install',
  });
  console.log(`\n${renderReport(evidence)}`);
  writeFileSync(join(workDir, 'evidence.json'), JSON.stringify(evidence, null, 2));
  console.log(`\nfull evidence: ${join(workDir, 'evidence.json')}`);
}
process.exit(result.error ? 1 : 0);
