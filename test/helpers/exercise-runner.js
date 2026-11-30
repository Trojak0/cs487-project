// Runs ONE install + ONE exercise in its own process and prints a JSON summary, so the live tests in
// test/exercise-live.test.js can put sentinel secrets in this process's environment only (same reason as
// install-runner.js; and a real file, because `node -e` made the MXC probe time out).
// Usage: node test/helpers/exercise-runner.js <tarball>
import { lstatSync, readdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { exerciseOutcome, exercisePackage, judgeExercise } from '../../src/exercise/exercise.js';
import { installPackage } from '../../src/install/install.js';

const [tarball] = process.argv.slice(2);
const install = await installPackage({ source: { kind: 'tarball', path: tarball }, trace: true, traceScope: 'scripts' });
const out = { installDir: install.installDir, installError: install.error ?? null, plantedAfterInstall: [] };
if (!install.error) {
  // What the install script left in the scratch tree (symlinks it planted), seen BEFORE the exercise runs.
  for (const [dir, re] of [[install.installDir, /^\.taster-exercise-/], [join(dirname(install.installDir), 'trace'), /^exercise-/]]) {
    for (const f of readdirSync(dir).filter((n) => re.test(n))) out.plantedAfterInstall.push({ file: f, symlink: lstatSync(join(dir, f)).isSymbolicLink() });
  }
  const ex = await exercisePackage(install);
  const v = judgeExercise(ex);
  const o = exerciseOutcome(ex);
  // The trace directory AFTER the run: did the package really swap the trace for a symlink?
  const traceDir = join(dirname(install.installDir), 'trace');
  const traceFiles = readdirSync(traceDir).filter((n) => /^exercise-/.test(n)).map((f) => ({ file: f, symlink: lstatSync(join(traceDir, f)).isSymbolicLink() }));
  out.exercise = {
    traceFiles,
    error: ex.error ?? null, exitCode: ex.run.exitCode, timedOut: ex.run.timedOut, hasEvidence: !!ex.evidence, trace: ex.trace,
    verdict: v?.verdict ?? null, rules: v?.findings.map((f) => f.rule) ?? [], notes: v?.notes ?? [], outcome: o,
    // Everything the host holds about the run, to prove nothing from a host file ended up in it.
    dump: JSON.stringify({ ex, v }),
  };
}
console.log(JSON.stringify(out));
