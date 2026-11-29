// Trace integrity (red-team finding RT-7). The strace logs sit in the sandbox's one writable directory, so an
// install script can delete or truncate its own log. These tests build the on-disk shape of an install
// (a trace dir with per-script logs and sidecars, plus npm's stdout) and check that tampering is a HIGH finding
// and that an honest run is not. The judge() tests also pin the wiring: the integrity checks run because
// installOutcome() carries the install result, so no caller can forget them (Adam's bug #1 was exactly that).
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { checkTraceIntegrity } from '../src/trace/integrity.js';
import { normalizeTrace } from '../src/trace/normalize.js';
import { installOutcome, judge } from '../src/verdict/verdict.js';

function fakeInstall({ stdout, logs = {}, scriptsRun = [] }) {
  const work = mkdtempSync(join(tmpdir(), 'taster-integrity-'));
  mkdirSync(join(work, 'trace'));
  mkdirSync(join(work, 'install'));
  for (const [f, body] of Object.entries(logs)) writeFileSync(join(work, 'trace', f), body);
  writeFileSync(join(work, 'trace', 'strace.log'), '');
  return { installDir: join(work, 'install'), trace: join(work, 'trace', 'strace.log'), scriptsRun, output: { stdout, stderr: '' } };
}
const BANNER = '\n> taster-redteam-tamper-delete@1.0.0 postinstall\n> node postinstall.js\n\nadded 1 package in 578ms\n';
const LOG = `20    00:00:00.000001 execve("/bin/sh", ["/bin/sh", "-c", "node postinstall.js"], 0x1 /* 3 vars */) = 0\n`;
const emptyEv = normalizeTrace('', { traceScope: 'scripts', source: 'install', workDir: '/w', installDir: '/w/install' });

test('a script npm announced but whose trace is gone is TRACE_MISSING (HIGH)', () => {
  const r = fakeInstall({ stdout: BANNER });
  assert.deepEqual(checkTraceIntegrity(r).map((f) => `${f.severity} ${f.rule}`), ['HIGH TRACE_MISSING']);
});

test('judge() runs the integrity checks because installOutcome() carries the install result', () => {
  const r = fakeInstall({ stdout: BANNER });
  const v = judge(emptyEv, installOutcome(r));
  assert.equal(v.verdict, 'MALICIOUS');
  assert.match(v.findings[0].summary, /taster-redteam-tamper-delete@1\.0\.0 postinstall/);
  assert.match(v.findings[0].summary, /no usable trace/, 'the wording must also be true when the log was truncated, not only deleted');
  assert.ok(!v.notes.some((n) => /No install scripts ran/.test(n)), 'a deleted trace is not reported as "no scripts ran"');
});

test('a hand-built { ok: true } (no install result) skips the integrity checks', () => {
  assert.equal(judge(emptyEv, { ok: true }).verdict, 'SAFE');
});

test('a hole of NUL bytes in a script log is TRACE_TAMPERED (HIGH)', () => {
  const r = fakeInstall({ stdout: BANNER, logs: { 'script.15.log': `${'\0'.repeat(4096)}${LOG}` } });
  assert.ok(checkTraceIntegrity(r).map((f) => f.rule).includes('TRACE_TAMPERED'));
});

test('a sidecar whose log was deleted is TRACE_TAMPERED (HIGH)', () => {
  const r = fakeInstall({ stdout: '', logs: { 'script.15.meta': 'p\tpostinstall\n' } });
  assert.deepEqual(checkTraceIntegrity(r).map((f) => `${f.severity} ${f.rule}`), ['HIGH TRACE_TAMPERED']);
});

test('an honest run has no findings, and scoped package names parse', () => {
  const scoped = '\n> @acme/thing@2.0.0 install\n> node-gyp rebuild\n';
  const honest = fakeInstall({ stdout: BANNER, logs: { 'script.15.log': LOG, 'script.15.meta': 'p\tpostinstall\n' }, scriptsRun: [{ pid: 20, package: 'taster-redteam-tamper-delete', event: 'postinstall' }] });
  assert.deepEqual(checkTraceIntegrity(honest), []);
  assert.deepEqual(checkTraceIntegrity(fakeInstall({ stdout: scoped, logs: { 'script.9.log': LOG }, scriptsRun: [{ pid: 20, package: null, event: null }] })), []);
  assert.deepEqual(checkTraceIntegrity(fakeInstall({ stdout: 'added 1 package\n' })), [], 'no scripts announced, none traced');
  assert.equal(judge(emptyEv, installOutcome(honest)).verdict, 'SAFE');
});

test('no trace or a missing trace directory is not an integrity finding (installOutcome covers that case)', () => {
  assert.deepEqual(checkTraceIntegrity({ trace: null }), []);
  assert.deepEqual(checkTraceIntegrity({ trace: '/nonexistent-taster-dir/strace.log', output: { stdout: BANNER } }), []);
});

test('on a wider-than-scripts trace the integrity checks are skipped (no per-script logs exist to match)', () => {
  // npm still prints its banners, but a scope-'all' trace has one log and no script.<pid>.log files. Checking it
  // would call every script deleted, so judge() only checks a scripts-only trace.
  const r = fakeInstall({ stdout: BANNER });
  const wide = normalizeTrace('', { traceScope: 'all', source: 'install', workDir: '/w', installDir: '/w/install' });
  assert.equal(judge(wide, installOutcome(r)).findings.length, 0);
});
