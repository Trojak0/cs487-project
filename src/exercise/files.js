// File handling for the exercise run: create the test program, reserve a trace file, read the trace back.
//
// Why this is its own module: both directories involved (the install directory and the trace directory) are
// writable by the package, because its install scripts ran there. Anything the HOST does in them is therefore
// a place where hostile code may have set a trap. Adam's first version scanned the directory for the highest
// "run number", wrote the program with writeFileSync and read the trace with readFileSync. A symlink planted
// by the package turned each of those into a host file overwrite or a host file read (reproduced with a
// replica, then pinned by test/exercise-files.test.js).
//
// The rules here, each one tested:
//  1. Never parse numbers out of names the package may have chosen. Count up from 1 and try each name.
//  2. Create with the 'wx' flag (O_CREAT|O_EXCL): it fails if ANYTHING is already at that name, including a
//     symlink, even a dangling one, and it never follows one.
//  3. The directories themselves can be swapped for symlinks (the package ran inside the scratch tree), so both
//     are checked to be real directories before anything is created in them.
//  4. Read the trace with O_NOFOLLOW and require a regular file, checked on the open descriptor (not on the
//     path, which could be swapped between the check and the read).
import { closeSync, constants, fstatSync, lstatSync, openSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const MAX_RUNS = 1000;

/** Throws unless `dir` is a real directory (not a symlink to one). Called right before creating files in it. */
export function assertRealDir(dir) {
  const st = lstatSync(dir);
  if (st.isSymbolicLink()) throw new Error(`${dir} is a symlink, not a directory: the package replaced it`);
  if (!st.isDirectory()) throw new Error(`${dir} is not a directory`);
}

/**
 * Create the program file and the (empty) trace file for a new run, under names nothing occupied.
 * @returns {{ id: number, programFile: string, traceFile: string }}
 */
export function createProgramFile(installDir, traceDir, source) {
  assertRealDir(installDir);
  assertRealDir(traceDir);
  for (let id = 1; id <= MAX_RUNS; id++) {
    const programFile = join(installDir, `.taster-exercise-${id}.cjs`);
    const traceFile = join(traceDir, `exercise-${id}.log`);
    let programFd;
    try {
      programFd = openSync(programFile, 'wx', 0o600);
    } catch (e) {
      if (e.code === 'EEXIST') continue; // a previous run, or somebody squatting on the name: skip it
      throw e;
    }
    try {
      // Reserve the trace name too. If it is taken, give the program name back and try the next number.
      closeSync(openSync(traceFile, 'wx', 0o600));
    } catch (e) {
      closeSync(programFd);
      // The program file stays behind as an unused empty file; harmless, and removing it by path would
      // itself be a path operation in a directory the package controls.
      if (e.code === 'EEXIST') continue;
      throw e;
    }
    try { writeFileSync(programFd, source); } finally { closeSync(programFd); }
    return { id, programFile, traceFile };
  }
  throw new Error(`no free run number in ${MAX_RUNS} tries; the scratch directory is full of exercise files`);
}

/**
 * Read a trace file the package could have replaced. Refuses symlinks and anything that is not a regular file.
 * @param {string} path
 */
export function readTraceFile(path) {
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  // ELOOP on a symlink. O_NONBLOCK: opening a FIFO the package made would otherwise wait forever for a writer
  // (a hang, not a verdict); it is a no-op for regular files.
  try {
    if (!fstatSync(fd).isFile()) throw new Error('trace path is not a regular file');
    return readFileSync(fd, 'utf8');
  } finally {
    closeSync(fd);
  }
}
