// Demo: pack the harmless fixture, install it inside the sandbox, print the InstallResult.
//   npm run demo:install                       (harmless fixture, scripts-only tracing)
//   npm run demo:hostile                       (the hostile simulation)
//   npm run demo:dep-hostile                   (clean package, hostile bundled dependency)
//   npm run demo:install -- --scope=all        (trace everything npm does, not just scripts)
//   npm run demo:install -- --no-trace         (untraced, to compare timing)
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { normalizeTrace } from '../trace/normalize.js';
import { renderReport } from '../trace/report.js';
import { judge, renderVerdict } from '../verdict/verdict.js';
import { installPackage } from './install.js';
import { packFixture } from './pack-fixture.js';

const arg = (name, fallback) => process.argv.find((a) => a.startsWith(`--${name}=`))?.split('=')[1] ?? fallback;
const trace = !process.argv.includes('--no-trace');
const traceScope = arg('scope', 'scripts');
const fixture = fileURLToPath(new URL(`../../test/fixtures/${arg('fixture', 'hello-pkg')}`, import.meta.url));
const packDir = mkdtempSync(join(tmpdir(), 'taster-pack-'));

const tgz = packFixture(fixture, packDir);

const result = await installPackage({ source: { kind: 'tarball', path: tgz }, trace, traceScope });
console.log(JSON.stringify(result, null, 2));

if (result.trace) {
  // Stage 6: turn the raw strace log into structured evidence, then render it for a human.
  const workDir = dirname(result.installDir);
  const evidence = normalizeTrace(readFileSync(result.trace, 'utf8'), {
    lifecycle: result.lifecycle,
    traceScope,
    scriptsRun: result.scriptsRun,
    workDir,
    installDir: result.installDir,
    nodePrefix: dirname(dirname(process.execPath)),
    source: 'install',
  });
  console.log(`\n${renderReport(evidence)}`);
  // The integrity check (RT-7) reads the per-script logs and sidecars, which only the scripts-only scope writes.
  const verdict = judge(evidence, traceScope === 'scripts' ? { installResult: result } : {});
  console.log(`\n${renderVerdict(verdict)}`);
  writeFileSync(join(workDir, 'verdict.json'), JSON.stringify(verdict, null, 2));
  writeFileSync(join(workDir, 'evidence.json'), JSON.stringify(evidence, null, 2));
  console.log(`\nfull evidence: ${join(workDir, 'evidence.json')}`);
}
process.exit(result.error ? 1 : 0);
