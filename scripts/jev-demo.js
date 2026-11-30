// Run one fixture in the sandbox, judge it with the rules AND with Jev, print both.
//   npm run demo:jev                              (hostile-pkg)
//   npm run demo:jev -- --fixture=hello-pkg
// Jev needs the rules verdict as input (it never computes it), so the demo does what the pipeline does:
// judge the install trace with the rules, then hand that verdict to Jev. The shipped weights are a PLACEHOLDER
// (src/jev/weights.json), so the result is advisory and the output says so.
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { installPackage } from '../src/install/install.js';
import { packFixture } from '../src/install/pack-fixture.js';
import { jevJudge, renderJev } from '../src/jev/jev.js';
import { normalizeTrace } from '../src/trace/normalize.js';
import { installOutcome, judge, renderVerdict } from '../src/verdict/verdict.js';

const name = process.argv.find((a) => a.startsWith('--fixture='))?.split('=')[1] ?? 'hostile-pkg';
const fixture = fileURLToPath(new URL(`../test/fixtures/${name}`, import.meta.url));
const tgz = packFixture(fixture, mkdtempSync(join(tmpdir(), 'taster-pack-')));
const result = await installPackage({ source: { kind: 'tarball', path: tgz }, traceScope: 'scripts' });
if (result.error || !result.trace) {
  // A check that could not run is never a pass (same rule as taster check).
  console.error(`install FAILED, nothing to judge: ${result.error ?? 'no trace'}`);
  process.exit(3);
}
const installEvidence = normalizeTrace(readFileSync(result.trace, 'utf8'), {
  lifecycle: result.lifecycle, traceScope: 'scripts', scriptsRun: result.scriptsRun,
  workDir: dirname(result.installDir), installDir: result.installDir,
  nodePrefix: dirname(dirname(process.execPath)), source: 'install',
});
const rulesVerdict = judge(installEvidence, installOutcome(result));
const jev = jevJudge({ installEvidence, rulesVerdict });
console.log(renderVerdict(rulesVerdict));
console.log();
console.log(renderJev(jev));
process.exit(0);
