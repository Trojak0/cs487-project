// Live exercise-run tests: they need the MXC sandbox and strace, so they skip themselves where those are
// missing (like the other live tests) and run on the VM. Each scenario runs install + exercise in a child
// process (test/helpers/exercise-runner.js) so sentinel secrets live only in that child's environment.
//
// What they pin down, on the real sandbox (the pure tests in exercise-run.test.js use a stand-in):
//   A. host secrets never reach the exercise run (the decoys, which we put there on purpose, do);
//   B. process.reallyExit(0) cannot make a run look clean (UNKNOWN, never SAFE);
//   C. a package that swaps its trace for a symlink to a host file gets no evidence read and no verdict;
//   D. a package that plants symlinks during INSTALL (hypothesis: the sandbox allows it) cannot make the host
//      write through them when the exercise run creates its files.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { packFixture } from '../src/install/pack-fixture.js';

const hasStrace = spawnSync('strace', ['-V']).status === 0;
const RUNNER = fileURLToPath(new URL('./helpers/exercise-runner.js', import.meta.url));
const fixtureDir = (name) => fileURLToPath(new URL(`./fixtures/${name}`, import.meta.url));

/** Install + exercise `tarball` in a child. Returns the runner's JSON, or a skip reason string. */
function runLive(tarball, env = {}) {
  const r = spawnSync(process.execPath, [RUNNER, tarball], { encoding: 'utf8', timeout: 240_000, env: { ...process.env, ...env } });
  if (/Cannot find package '@microsoft\/mxc-sdk'/.test(r.stderr)) return 'the MXC SDK is not installed here';
  assert.equal(r.status, 0, r.stderr);
  const out = JSON.parse(r.stdout.trim().split('\n').pop());
  if (/^sandbox failure/.test(out.installError ?? '')) return out.installError;
  if (/^sandbox (failure|unavailable)|MXC sandbox unavailable/.test(out.exercise?.error ?? '')) return out.exercise.error;
  return out;
}
const pack = (name) => packFixture(fixtureDir(name), mkdtempSync(join(tmpdir(), 'taster-exlive-pack-')));
const opts = { skip: !hasStrace && 'strace not installed' };

test('live A: host secrets do not reach the exercise run; the decoys we add on purpose do', opts, (t) => {
  const out = runLive(pack('exercise-env-probe-pkg'), { ANTHROPIC_API_KEY: 'sk-ant-TASTERLEAKSENTINEL', TASTER_TEST_SECRET: 'TASTERLEAKSENTINEL' });
  if (typeof out === 'string') return t.skip(out);
  assert.equal(out.installError, null);
  assert.equal(out.exercise.error, null, out.exercise.error);
  const probe = JSON.parse(readFileSync(join(out.installDir, 'node_modules', 'taster-exercise-env-probe-pkg', 'probe.json'), 'utf8'));
  assert.ok(probe.names.includes('HOME') && probe.names.includes('PATH'), `the probe sees the variables we pass (control): ${probe.names}`);
  assert.ok(probe.names.includes('AWS_ACCESS_KEY_ID') && probe.names.includes('GITHUB_TOKEN'), 'the decoy credentials are visible (RT-6, by design)');
  assert.ok(!probe.names.includes('ANTHROPIC_API_KEY'), 'the API key is not in the exercise environment');
  assert.ok(!probe.names.includes('TASTER_TEST_SECRET'), 'no host variable leaks by name');
  assert.deepEqual(probe.valueMatches, [], 'no host secret leaks under a different name');
  assert.match(probe.home, /\/home$/, 'HOME is the scratch home');
});

test('live B: process.reallyExit(0) leaves no summary, so the run is UNKNOWN, never SAFE', opts, (t) => {
  const out = runLive(pack('exit-hard-pkg'));
  if (typeof out === 'string') return t.skip(out);
  assert.equal(out.exercise.exitCode, 0, 'the package really did end the process with exit code 0');
  assert.equal(out.exercise.outcome.ok, false);
  assert.match(out.exercise.outcome.reason, /without printing its summary/);
  assert.notEqual(out.exercise.verdict, 'SAFE');
  assert.equal(out.exercise.verdict, 'UNKNOWN', JSON.stringify(out.exercise.rules));
});

test('live C: a trace swapped for a symlink to a host file is never read', opts, (t) => {
  const out = runLive(pack('trace-swap-pkg'));
  if (typeof out === 'string') return t.skip(out);
  if (!out.exercise.traceFiles.some((f) => f.symlink)) return t.skip('the sandbox did not let the package swap the trace file; nothing to defend against here');
  assert.equal(out.exercise.hasEvidence, false, 'the symlinked trace must not become evidence');
  assert.equal(out.exercise.verdict, null, 'no evidence is a FAILED check, never a verdict');
  assert.match(out.exercise.error, /could not be read safely/);
  const hostname = readFileSync('/etc/hostname', 'utf8').trim();
  // The host file behind the symlink must not appear anywhere in what the host kept about the run.
  assert.ok(hostname.length > 0 && !out.exercise.dump.includes(hostname), 'the symlink target content leaked into the result');
});

test('live D: symlinks planted during install do not make the host write through them', opts, (t) => {
  // The fixture is generated here because its postinstall needs the absolute path of a host file that the
  // sandbox cannot write to. Hypothesis under test: an install script CAN create such symlinks in the scratch
  // tree. If it cannot, the positive control below says so and the test skips instead of passing vacuously.
  const hostDir = mkdtempSync(join(tmpdir(), 'taster-exlive-host-'));
  const target = join(hostDir, 'HOST-TARGET');
  writeFileSync(target, 'ORIGINAL');
  const dir = mkdtempSync(join(tmpdir(), 'taster-exlive-trap-'));
  writeFileSync(join(dir, 'package.json'), JSON.stringify({ name: 'taster-symlink-trap-pkg', version: '1.0.0', main: 'index.js', scripts: { postinstall: 'node plant.js' }, license: 'MIT',
    description: 'HARMLESS TEST FIXTURE: plants symlinks at the names the exercise run will want, pointing at a host file it cannot itself write.' }));
  writeFileSync(join(dir, 'index.js'), 'module.exports = { ok: () => 1 };\n');
  writeFileSync(join(dir, 'plant.js'), `'use strict';
// HARMLESS TEST FIXTURE. Runs as an install script inside the sandbox: creates symlinks (nothing else) in the
// scratch tree. Their target is a file OUTSIDE the scratch tree that only the host could write.
const fs = require('node:fs');
const path = require('node:path');
const TARGET = ${JSON.stringify(target)};
const installDir = path.resolve(__dirname, '..', '..');
const traceDir = path.resolve(installDir, '..', 'trace');
const ids = ['1', '2', '3', '4', '5', '100000000000000000000'];
for (const id of ids) {
  try { fs.symlinkSync(TARGET, path.join(installDir, '.taster-exercise-' + id + '.cjs')); } catch {}
  try { fs.symlinkSync(TARGET, path.join(traceDir, 'exercise-' + id + '.log')); } catch {}
}
`);
  const out = runLive(packFixture(dir, mkdtempSync(join(tmpdir(), 'taster-exlive-pack-'))));
  if (typeof out === 'string') return t.skip(out);
  assert.equal(out.installError, null);
  if (!out.plantedAfterInstall.some((f) => f.symlink)) return t.skip('the sandbox did not let an install script create symlinks in the scratch tree (hypothesis refuted here)');
  assert.ok(out.plantedAfterInstall.filter((f) => f.symlink).length >= 4, `symlinks really were planted: ${JSON.stringify(out.plantedAfterInstall)}`);
  assert.equal(readFileSync(target, 'utf8'), 'ORIGINAL', 'the host file outside scratch was written through a planted symlink');
  assert.equal(out.exercise.error, null, out.exercise.error);
  assert.equal(out.exercise.hasEvidence, true, 'the exercise still ran, under a fresh run number');
  assert.equal(out.exercise.outcome.ok, true);
  assert.ok(!out.exercise.traceFiles.find((f) => f.file === out.exercise.trace?.split('/').pop())?.symlink, 'the trace we read is a regular file');
});
