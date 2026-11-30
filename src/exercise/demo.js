// Demo: install a fixture in the sandbox, then exercise it, and print both verdicts side by side.
//   npm run demo:exercise                                   (require-time-pkg: install SAFE, exercise MALICIOUS)
//   npm run demo:exercise -- --fixture=api-time-pkg         (clean on install and on require; its API attacks)
//   npm run demo:exercise -- --fixture=benign-lib-pkg       (SAFE both times)
// The point of the side-by-side: the install stage only sees install scripts, so a package that attacks on
// require() or from its API looks clean there. The exercise run is what catches it.
// (4b: the test program is always the deterministic template. The model-written program arrives in 4c.)
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { printable } from '../cli/taster.js';
import { installPackage } from '../install/install.js';
import { packFixture } from '../install/pack-fixture.js';
import { normalizeTrace } from '../trace/normalize.js';
import { renderReport } from '../trace/report.js';
import { installOutcome, judge } from '../verdict/verdict.js';
import { exerciseOutcome, exercisePackage, judgeExercise, parseSummary } from './exercise.js';

const arg = (name, fallback) => process.argv.find((a) => a.startsWith(`--${name}=`))?.split('=')[1] ?? fallback;
const name = arg('fixture', 'require-time-pkg');
if (!/^[\w-]+$/.test(name)) throw new Error('fixture names are plain folder names under test/fixtures');
const fixture = fileURLToPath(new URL(`../../test/fixtures/${name}`, import.meta.url));

const tgz = packFixture(fixture, mkdtempSync(join(tmpdir(), 'taster-pack-')));
const install = await installPackage({ source: { kind: 'tarball', path: tgz } });
if (install.error) {
  console.log(`install failed: ${printable(install.error)}`);
  process.exit(1);
}
const workDir = dirname(install.installDir);
const installEvidence = normalizeTrace(readFileSync(install.trace, 'utf8'), {
  lifecycle: install.lifecycle, traceScope: 'scripts', scriptsRun: install.scriptsRun, workDir,
  installDir: install.installDir, nodePrefix: dirname(dirname(process.execPath)), source: 'install',
});
const installVerdict = judge(installEvidence, installOutcome(install));

const ex = await exercisePackage(install);
const exVerdict = judgeExercise(ex);

console.log(`TASTER exercise demo: ${printable(install.package.name)}@${printable(install.package.version)}`);
console.log(`test program: ${ex.program.generator}`);
for (const n of ex.program.notes) console.log(`  note: ${printable(n.length > 300 ? `${n.slice(0, 300)}...` : n)}`);
const s = parseSummary(ex.output.stdout);
if (s) console.log(`  summary (printed by the program next to the package, so informational only): loaded via ${printable(s.load?.how)}, ${printable(s.calls)} calls (${printable(JSON.stringify(s.outcomes))}), paths: ${printable((s.paths ?? []).slice(0, 8).join(', '))}${(s.paths?.length ?? 0) > 8 ? ', ...' : ''}`);
const outcome = exerciseOutcome(ex);
console.log(`  run: exit ${ex.run.exitCode}, ${ex.run.durationMs} ms${ex.run.timedOut ? ', TIMED OUT' : ''}${ex.error ? `, error: ${printable(ex.error)}` : ''}; finished cleanly: ${outcome.ok ? 'yes' : `NO (${printable(outcome.reason)})`}`);

// Side by side: one column per stage, one row per finding (rule, severity).
const col = (v) => (v ? [`VERDICT: ${v.verdict}`, ...(v.findings.length ? v.findings.map((f) => `[${f.severity}] ${f.rule}`) : ['no findings'])] : ['VERDICT: (no evidence)']);
const left = col(installVerdict);
const right = col(exVerdict);
const W = 40;
console.log(`\n${'INSTALL (stage 1, scripts traced)'.padEnd(W)}  EXERCISE (stage 4, program traced)`);
console.log(`${'-'.repeat(W)}  ${'-'.repeat(W)}`);
for (let i = 0; i < Math.max(left.length, right.length); i++) console.log(`${(left[i] ?? '').padEnd(W)}  ${right[i] ?? ''}`);

if (exVerdict) {
  console.log('\nexercise findings:');
  for (const f of exVerdict.findings) console.log(`  [${f.severity}] ${f.rule} (${printable(f.origin)}): ${printable(f.summary)}`);
  for (const n of [...installVerdict.notes.map((x) => `install: ${x}`), ...exVerdict.notes.map((x) => `exercise: ${x}`)]) console.log(`  note: ${printable(n)}`);
  console.log(`\n${printable(renderReport(ex.evidence)).replace(/\\x0a/g, '\n')}`);
  writeFileSync(join(workDir, 'exercise-evidence.json'), JSON.stringify(ex.evidence, null, 2));
  writeFileSync(join(workDir, 'exercise-verdict.json'), JSON.stringify(exVerdict, null, 2));
  writeFileSync(join(workDir, 'exercise-program.cjs'), ex.program.source);
  console.log(`\nprogram, evidence and verdict: ${printable(workDir)}/exercise-{program.cjs,evidence.json,verdict.json}`);
}
process.exit(ex.error || !exVerdict ? 1 : 0);
