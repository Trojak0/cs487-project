// RT-10: the host reads (and writes) files in directories a hostile package can write.
//
// The sandbox's trace directory is writable by the install scripts, and an install script CAN create symlinks and
// FIFOs there (confirmed on the VM). The host then handled those paths with plain readFileSync / writeFileSync, which
// follow symlinks and block on FIFOs:
//  - mergeTraceFiles() writes the merged trace to <trace dir>/strace.log. A package that pre-creates that name as a
//    symlink to a file on the host gets it overwritten with trace lines (an arbitrary file write as the user);
//  - the per-script logs, their sidecars, and every installed package.json were read through symlinks (content of a
//    host file becomes "evidence" or "a manifest") and through FIFOs (the host hangs forever, a denial of analysis).
// The exercise run already refuses all of this (src/exercise/files.js, RT-3); the install side did not.
//
// Everything here runs on the host with temp files, no sandbox: the victims are files THIS TEST creates.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test, { after } from 'node:test';
import { checkTraceIntegrity } from '../src/trace/integrity.js';
import { mergeTraceFiles } from '../src/trace/merge.js';
import { readRegularFile } from '../src/trace/safe-read.js';
import { listPackages } from '../src/pipeline/packages.js';

const scratch = mkdtempSync(join(tmpdir(), 'taster-rt10-'));
after(() => rmSync(scratch, { recursive: true, force: true }));
let n = 0;
const fresh = (label) => { const d = join(scratch, `${label}${++n}`); mkdirSync(d); return d; };
const LOG = '20    00:00:00.000001 execve("/bin/sh", ["/bin/sh", "-c", "node postinstall.js"], 0x1 /* 3 vars */) = 0\n';
const MARK = 'RT10-HOST-SECRET-MARKER';
/** A host file the "package" tries to reach: this test made it, so nothing real is at risk. */
const victim = (body = `${MARK}\n`) => { const f = join(fresh('victim'), 'host-file.txt'); writeFileSync(f, body); return f; };
const hasMkfifo = spawnSync('mkfifo', ['--version']).status === 0;
const fifo = (path) => { const r = spawnSync('mkfifo', [path]); assert.equal(r.status, 0, String(r.stderr)); };

/** Run `body` in a child node process with a timeout: a host that blocks on a FIFO fails the test instead of hanging it. */
function inChild(body, ms = 4000) {
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', body], { encoding: 'utf8', timeout: ms });
  return { hung: r.error?.code === 'ETIMEDOUT' || r.signal === 'SIGTERM', status: r.status, stdout: r.stdout, stderr: r.stderr };
}
const src = (p) => new URL(`../src/${p}`, import.meta.url).href;

// ---- writing: the merged trace must never go through a symlink ----------------------------------------------
test('a symlink pre-created at the merged-trace path does not let the host overwrite the file it points at', () => {
  const dir = fresh('trace');
  writeFileSync(join(dir, 'script.9.log'), LOG);
  const target = victim('original host content\n');
  symlinkSync(target, join(dir, 'strace.log'));
  mergeTraceFiles(dir, join(dir, 'strace.log'));
  assert.equal(readFileSync(target, 'utf8'), 'original host content\n', 'the host file was overwritten through the symlink');
});

test('the merged trace is still written, as a regular file at that path, when a symlink was in the way', () => {
  const dir = fresh('trace');
  writeFileSync(join(dir, 'script.9.log'), LOG);
  symlinkSync(victim(), join(dir, 'strace.log'));
  mergeTraceFiles(dir, join(dir, 'strace.log'));
  assert.match(readFileSync(join(dir, 'strace.log'), 'utf8'), /execve/, 'the merge output is where the pipeline will look for it');
});

test('a dangling symlink at the merged-trace path does not create the file it points at', () => {
  const dir = fresh('trace');
  writeFileSync(join(dir, 'script.9.log'), LOG);
  const ghost = join(fresh('ghost'), 'created-by-host.txt');
  symlinkSync(ghost, join(dir, 'strace.log'));
  mergeTraceFiles(dir, join(dir, 'strace.log'));
  assert.equal(existsSync(ghost), false, 'the host created a file where the package pointed');
});

// ---- reading: logs, sidecars, manifests --------------------------------------------------------------------
test('a trace log that is a symlink to a host file contributes nothing to the merged trace', () => {
  const dir = fresh('trace');
  symlinkSync(victim(`20    00:00:00.000001 execve("/bin/sh", ["/bin/sh", "-c", "${MARK}"], 0x1 /* 3 vars */) = 0\n`), join(dir, 'script.9.log'));
  mergeTraceFiles(dir, join(dir, 'strace.log'));
  assert.doesNotMatch(readFileSync(join(dir, 'strace.log'), 'utf8'), new RegExp(MARK));
});

test('a trace log that is a symlink is TRACE_TAMPERED (HIGH): a log that is not a regular file is never honest', () => {
  const dir = fresh('install');
  const trace = join(dir, 'trace');
  mkdirSync(trace);
  writeFileSync(join(trace, 'strace.log'), '');
  symlinkSync(victim(), join(trace, 'script.9.log'));
  const found = checkTraceIntegrity({ installDir: join(dir, 'install'), trace: join(trace, 'strace.log'), scriptsRun: [], output: { stdout: '', stderr: '' } });
  assert.deepEqual(found.map((f) => `${f.severity} ${f.rule}`), ['HIGH TRACE_TAMPERED']);
  assert.match(found[0].summary, /not a regular file/);
});

test('a sidecar that is a symlink to a host file is not read: the script stays unidentified (lifecycle:unknown, judged)', () => {
  const dir = fresh('trace');
  writeFileSync(join(dir, 'script.9.log'), LOG);
  symlinkSync(victim('stolen-pkg\tpostinstall\n'), join(dir, 'script.9.meta'));
  const r = mergeTraceFiles(dir, join(dir, 'strace.log'));
  assert.deepEqual(r.scripts, [{ pid: 20, package: null, event: null }]);
});

test('an installed package.json that is a symlink to a host JSON file is not taken as the manifest', () => {
  const installDir = fresh('inst');
  const pkg = join(installDir, 'node_modules', 'evil');
  mkdirSync(pkg, { recursive: true });
  symlinkSync(victim(JSON.stringify({ name: 'evil', version: '9.9.9', description: MARK })), join(pkg, 'package.json'));
  const [p] = listPackages(installDir);
  assert.equal(p.version, '0.0.0', 'the version came from the host file');
  assert.equal(JSON.stringify(p.manifest).includes(MARK), false, 'the host file became the manifest');
  assert.match(p.manifestError, /missing or unreadable/);
});

// ---- FIFOs: a hang is a denial of analysis -----------------------------------------------------------------
test('a trace log that is a FIFO does not hang the merge', { skip: !hasMkfifo && 'mkfifo not available' }, () => {
  const dir = fresh('trace');
  fifo(join(dir, 'script.9.log'));
  const r = inChild(`import { mergeTraceFiles } from '${src('trace/merge.js')}'; mergeTraceFiles(${JSON.stringify(dir)}, ${JSON.stringify(join(dir, 'strace.log'))}); console.log('done');`);
  assert.equal(r.hung, false, 'the host blocked on a FIFO the package made');
  assert.match(r.stdout, /done/);
});

test('a package.json that is a FIFO does not hang the package listing', { skip: !hasMkfifo && 'mkfifo not available' }, () => {
  const installDir = fresh('inst');
  const pkg = join(installDir, 'node_modules', 'evil');
  mkdirSync(pkg, { recursive: true });
  fifo(join(pkg, 'package.json'));
  const r = inChild(`import { listPackages } from '${src('pipeline/packages.js')}'; console.log(listPackages(${JSON.stringify(installDir)}).length);`);
  assert.equal(r.hung, false, 'the host blocked on a FIFO the package made');
  assert.match(r.stdout, /1/);
});

// ---- the shared reader ------------------------------------------------------------------------------------
test('readRegularFile reads a regular file', () => {
  assert.equal(readRegularFile(victim('hello\n')), 'hello\n');
});

test('readRegularFile refuses a symlink, even to a regular file', () => {
  const link = join(fresh('l'), 'link');
  symlinkSync(victim(), link);
  assert.throws(() => readRegularFile(link), /symlink|ELOOP|regular/i);
});

test('readRegularFile refuses a directory', () => {
  assert.throws(() => readRegularFile(fresh('d')), /regular|EISDIR/i);
});

// In a child: a plain readFileSync of /dev/zero never ends and takes the process down (std::bad_alloc, seen on the
// first run of this file against the stub), so a reader that does not refuse must fail this test, not kill the runner.
test('readRegularFile refuses a device such as /dev/zero without exhausting memory', () => {
  const r = inChild(`import { readRegularFile } from '${src('trace/safe-read.js')}'; try { readRegularFile('/dev/zero'); console.log('read'); } catch { console.log('refused'); }`, 8000);
  assert.equal(r.hung, false, 'the reader kept reading a device');
  assert.match(r.stdout, /refused/, `status ${r.status}: ${String(r.stderr).slice(0, 120)}`);
});

test('readRegularFile refuses a file over the size cap', () => {
  assert.throws(() => readRegularFile(victim('x'.repeat(2000)), { maxBytes: 1000 }), /too large|size/i);
});

test('readRegularFile returns null-free text for a file at exactly the cap', () => {
  assert.equal(readRegularFile(victim('x'.repeat(1000)), { maxBytes: 1000 }).length, 1000);
});

test('readRegularFile on a missing file throws ENOENT, so callers keep their existing "missing" handling', () => {
  assert.throws(() => readRegularFile(join(fresh('m'), 'nope')), (e) => e.code === 'ENOENT');
});

test('readRegularFile on a FIFO does not hang', { skip: !hasMkfifo && 'mkfifo not available' }, () => {
  const f = join(fresh('f'), 'pipe');
  fifo(f);
  const r = inChild(`import { readRegularFile } from '${src('trace/safe-read.js')}'; try { readRegularFile(${JSON.stringify(f)}); } catch { console.log('refused'); }`);
  assert.equal(r.hung, false);
  assert.match(r.stdout, /refused/);
});
