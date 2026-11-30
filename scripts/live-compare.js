// Live run of stage 7 on real Evidence (npm run live:compare). NOT part of `npm test`; needs the sandbox (the VM).
// No model and no API key: claims come from the real static extractor, or are hand-written cover stories.
//
// For each case: install the fixture traced, normalize the trace, optionally run the deterministic template
// exercise program (tagged 'template'), compare the claims with the Evidence and print the Comparison next to
// the rules verdict. Writes docs/live-runs/compare.md.
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { extractClaims } from '../src/claims/claims.js';
import { compareClaims, renderComparison } from '../src/compare/compare.js';
import { exercisePackage } from '../src/exercise/exercise.js';
import { installPackage } from '../src/install/install.js';
import { packFixture } from '../src/install/pack-fixture.js';
import { normalizeTrace } from '../src/trace/normalize.js';
import { installOutcome, judge } from '../src/verdict/verdict.js';
import { CASES } from './live-compare-cases.js';
import { checkPrediction, renderReport } from './live-compare-report.js';

const REPO = fileURLToPath(new URL('../', import.meta.url));
const OUT = join(REPO, 'docs', 'live-runs', 'compare.md');
const installs = new Map(); // fixture -> { install, evidence, exercise }

async function prepare(fixture, wantExercise) {
  let run = installs.get(fixture);
  if (!run) {
    const tgz = packFixture(join(REPO, 'test', 'fixtures', fixture), mkdtempSync(join(tmpdir(), 'taster-live-pack-')));
    const install = await installPackage({ source: { kind: 'tarball', path: tgz } });
    if (install.error) throw new Error(`install of ${fixture} failed: ${install.error}`);
    const evidence = normalizeTrace(readFileSync(install.trace, 'utf8'), {
      lifecycle: install.lifecycle, traceScope: 'scripts', scriptsRun: install.scriptsRun, workDir: dirname(install.installDir),
      installDir: install.installDir, nodePrefix: dirname(dirname(process.execPath)), source: 'install',
    });
    run = { install, evidence, exercise: null };
    installs.set(fixture, run);
  }
  if (wantExercise && !run.exercise) {
    run.exercise = await exercisePackage(run.install);
    if (run.exercise.error || !run.exercise.evidence) throw new Error(`exercise of ${fixture} failed: ${run.exercise.error ?? 'no evidence'}`);
  }
  return run;
}

const rows = [];
for (const c of CASES) {
  const run = await prepare(c.fixture, c.exercise);
  const claims = c.claims === 'static' ? await extractClaims(run.install, { llm: false }) : c.claims();
  const list = [run.evidence, ...(c.exercise ? [{ evidence: run.exercise.evidence, program: 'template' }] : [])];
  const comparison = compareClaims(claims, list, { home: join(dirname(run.install.installDir), 'home') });
  const verdict = judge(run.evidence, installOutcome(run.install));
  const check = checkPrediction(c.predict, comparison);
  console.log(`\n## ${c.title}\n${renderComparison(comparison)}\n\nrules verdict (install): ${verdict.verdict}\nprediction held: ${check.ok ? 'yes' : `NO: ${check.problems.join('; ')}`}`);
  rows.push({
    id: c.id, title: c.title, why: c.why, predict: c.predict, check, verdict: verdict.verdict,
    source: c.claims === 'static' ? 'static extractor' : 'hand-written', rendered: renderComparison(comparison),
    findings: comparison.findings.map((f) => `${f.rule}:${f.severity}`),
  });
}
mkdirSync(dirname(OUT), { recursive: true });
writeFileSync(OUT, `${renderReport(rows, { at: new Date().toISOString(), node: process.version, platform: `${process.platform}-${process.arch}` })}\n`);
console.log(`\nreport written to ${OUT}`);
process.exit(rows.every((r) => r.check.ok) ? 0 : 1);
