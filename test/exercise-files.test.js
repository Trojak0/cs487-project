// The exercise run writes a program into the install directory and reads a trace back from the scratch
// directory. Both directories are writable by the package (an install script ran there). Hypothesis, proven
// with a replica before this test: a package can plant a symlink where the host is about to write, and the
// host's writeFileSync follows it, overwriting a host file. This is the failing-test-first for that hole.
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, readFileSync, rmSync, symlinkSync, writeFileSync, lstatSync, readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { spawnSync } from 'node:child_process';
import { createProgramFile, readTraceFile } from '../src/exercise/files.js';

function scratch() {
  const root = mkdtempSync(join(tmpdir(), 'taster-exfiles-'));
  const installDir = join(root, 'install');
  const traceDir = join(root, 'trace');
  mkdirSync(installDir); mkdirSync(traceDir);
  const hostFile = join(root, 'HOST-FILE-outside-scratch');
  writeFileSync(hostFile, 'ORIGINAL');
  return { root, installDir, traceDir, hostFile };
}

test('a symlink planted at an absurdly large run id does not make us overwrite a host file', () => {
  const s = scratch();
  // The attacker names the file so its number parses as the biggest id: nextRunId then picks the NEXT one,
  // which the attacker can also pre-plant. With a 21-digit id Number() loses precision, so "id + 1" lands
  // back on the planted name itself.
  symlinkSync(s.hostFile, join(s.installDir, '.taster-exercise-100000000000000000000.cjs'));
  let r;
  try { r = createProgramFile(s.installDir, s.traceDir, 'PROGRAM'); } catch { /* refusing is allowed */ }
  assert.equal(readFileSync(s.hostFile, 'utf8'), 'ORIGINAL', 'the host file outside scratch was overwritten through a symlink');
  if (r) assert.equal(lstatSync(r.programFile).isSymbolicLink(), false, 'the program must be a regular file we created');
});

test('a symlink planted at the obvious next id is not followed', () => {
  const s = scratch();
  symlinkSync(s.hostFile, join(s.installDir, '.taster-exercise-1.cjs'));
  const r = createProgramFile(s.installDir, s.traceDir, 'PROGRAM');
  assert.equal(readFileSync(s.hostFile, 'utf8'), 'ORIGINAL');
  assert.equal(lstatSync(r.programFile).isSymbolicLink(), false);
  assert.equal(readFileSync(r.programFile, 'utf8'), 'PROGRAM');
});

test('a dangling symlink at every plausible id cannot redirect the write', () => {
  const s = scratch();
  const target = join(s.root, 'does-not-exist-yet');
  for (let i = 1; i <= 5; i++) symlinkSync(target, join(s.installDir, `.taster-exercise-${i}.cjs`));
  let r;
  try { r = createProgramFile(s.installDir, s.traceDir, 'PROGRAM'); } catch { /* refusing is allowed */ }
  assert.throws(() => lstatSync(target), 'nothing may be created at the symlink target');
  if (r) assert.equal(lstatSync(r.programFile).isSymbolicLink(), false);
});

test('a second run never reuses or overwrites the first run\'s program', () => {
  const s = scratch();
  const a = createProgramFile(s.installDir, s.traceDir, 'FIRST');
  const b = createProgramFile(s.installDir, s.traceDir, 'SECOND');
  assert.notEqual(a.programFile, b.programFile);
  assert.equal(readFileSync(a.programFile, 'utf8'), 'FIRST');
  assert.equal(readFileSync(b.programFile, 'utf8'), 'SECOND');
});

test('a regular file squatting on the chosen name is not overwritten', () => {
  const s = scratch();
  writeFileSync(join(s.installDir, '.taster-exercise-1.cjs'), 'SQUATTER');
  const r = createProgramFile(s.installDir, s.traceDir, 'PROGRAM');
  assert.equal(readFileSync(join(s.installDir, '.taster-exercise-1.cjs'), 'utf8'), 'SQUATTER');
  assert.equal(readFileSync(r.programFile, 'utf8'), 'PROGRAM');
});

test('reading the trace: a symlink or a directory is refused, a regular file is read', () => {
  const s = scratch();
  const real = join(s.traceDir, 'exercise-1.log');
  writeFileSync(real, 'LINE\n');
  assert.equal(readTraceFile(real), 'LINE\n');
  writeFileSync(s.hostFile, 'HOST SECRET CONTENT');
  const link = join(s.traceDir, 'exercise-2.log');
  symlinkSync(s.hostFile, link);
  assert.throws(() => readTraceFile(link), 'a symlinked trace must be refused, not read');
  const dir = join(s.traceDir, 'exercise-3.log');
  mkdirSync(dir);
  assert.throws(() => readTraceFile(dir));
});

test('the files we create are the only new entries (nothing left behind)', () => {
  const s = scratch();
  createProgramFile(s.installDir, s.traceDir, 'PROGRAM');
  assert.equal(readdirSync(s.installDir).length, 1);
});

test('a symlink planted at the trace name is not truncated or reused', () => {
  const s = scratch();
  symlinkSync(s.hostFile, join(s.traceDir, 'exercise-1.log'));
  const r = createProgramFile(s.installDir, s.traceDir, 'PROGRAM');
  assert.equal(readFileSync(s.hostFile, 'utf8'), 'ORIGINAL', 'reserving the trace name followed a symlink');
  assert.notEqual(r.id, 1, 'a taken trace name must move us to the next number');
  assert.equal(lstatSync(r.traceFile).isSymbolicLink(), false);
});

test('a FIFO where the trace should be is refused, not waited on forever', (t) => {
  const s = scratch();
  const fifo = join(s.traceDir, 'exercise-9.log');
  if (spawnSync('mkfifo', [fifo]).status !== 0) return t.skip('mkfifo not available');
  assert.throws(() => readTraceFile(fifo));
});

// The directories themselves can be swapped: the package ran inside the scratch tree, so it could have
// replaced <work>/trace (or <work>/install) with a symlink to somewhere else. Files created "inside" them
// would then land at the symlink's target, on the host.
test('a trace directory replaced by a symlink is refused and nothing is created at its target', () => {
  const s = scratch();
  const elsewhere = join(s.root, 'elsewhere');
  mkdirSync(elsewhere);
  rmSync(s.traceDir, { recursive: true });
  symlinkSync(elsewhere, s.traceDir);
  assert.throws(() => createProgramFile(s.installDir, s.traceDir, 'PROGRAM'), /symlink|not a directory/i);
  assert.deepEqual(readdirSync(elsewhere), [], 'a file was created through the symlinked directory');
  assert.deepEqual(readdirSync(s.installDir), [], 'no program was left behind either');
});

test('an install directory replaced by a symlink is refused too', () => {
  const s = scratch();
  const elsewhere = join(s.root, 'elsewhere2');
  mkdirSync(elsewhere);
  rmSync(s.installDir, { recursive: true });
  symlinkSync(elsewhere, s.installDir);
  assert.throws(() => createProgramFile(s.installDir, s.traceDir, 'PROGRAM'), /symlink|not a directory/i);
  assert.deepEqual(readdirSync(elsewhere), []);
});
