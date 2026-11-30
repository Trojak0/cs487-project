// taster check: the lockfile planner, the "never PASS a broken check" rule, and a live end-to-end run.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { EXIT, findingsByScript, outcome, printable } from '../src/cli/taster.js';
import { packFixture } from '../src/install/pack-fixture.js';
import { planProjectFetch, prepareProject } from '../src/install/project.js';

const LINUX = { platform: 'linux', arch: 'x64', libc: 'glibc' };
const reg = (name, extra = {}) => ({ version: '1.0.0', resolved: `https://registry.npmjs.org/${name}/-/${name}-1.0.0.tgz`, integrity: 'sha512-x', ...extra });
const lockOf = (packages) => ({ lockfileVersion: 3, packages: { '': { name: 'app' }, ...packages } });

// ---- planProjectFetch -------------------------------------------------------------------------

test('registry packages are downloaded; bundled ones ship inside their parent and are not', () => {
  const plan = planProjectFetch(lockOf({
    'node_modules/a': reg('a'),
    'node_modules/@s/b': reg('b'),
    'node_modules/a/node_modules/c': { version: '1.0.0', inBundle: true },
  }), LINUX);
  assert.deepEqual(plan.downloads.map((d) => d.name), ['a', '@s/b']);
  assert.deepEqual(plan.unsupported, []);
});

test('optional packages for another platform are skipped, like npm ci does', () => {
  const plan = planProjectFetch(lockOf({
    'node_modules/@img/sharp-linux-x64': reg('x', { optional: true, os: ['linux'], cpu: ['x64'], libc: ['glibc'] }),
    'node_modules/@img/sharp-linuxmusl-x64': reg('y', { optional: true, os: ['linux'], cpu: ['x64'], libc: ['musl'] }),
    'node_modules/@img/sharp-win32-x64': reg('z', { optional: true, os: ['win32'], cpu: ['x64'] }),
    'node_modules/@esbuild/linux-arm64': reg('w', { optional: true, os: ['linux'], cpu: ['arm64'] }),
  }), LINUX);
  assert.deepEqual(plan.downloads.map((d) => d.name), ['@img/sharp-linux-x64']);
  assert.deepEqual(plan.skipped, ['@img/sharp-linuxmusl-x64', '@img/sharp-win32-x64', '@esbuild/linux-arm64']);
});

test('"!x" in os/cpu excludes a platform', () => {
  const plan = planProjectFetch(lockOf({ 'node_modules/a': reg('a', { optional: true, os: ['!linux'] }) }), LINUX);
  assert.deepEqual(plan.skipped, ['a']);
});

test('anything we cannot install offline is reported, never silently dropped', () => {
  const plan = planProjectFetch(lockOf({
    'node_modules/g': { version: '1.0.0', resolved: 'git+ssh://git@github.com/x/g.git#abc' },
    'node_modules/l': { resolved: 'packages/l', link: true },
    'node_modules/n': reg('n', { integrity: undefined }),
    'node_modules/w': reg('w', { os: ['win32'] }), // required, but not for this platform
  }), LINUX);
  assert.equal(plan.downloads.length, 0);
  assert.equal(plan.unsupported.length, 4);
  assert.match(plan.unsupported.join('\n'), /^g: .*git\+ssh/m);
  assert.match(plan.unsupported.join('\n'), /^l: linked/m);
  assert.match(plan.unsupported.join('\n'), /^n: no integrity/m);
  assert.match(plan.unsupported.join('\n'), /^w: not installable/m);
});

test('a lockfileVersion 1 lockfile is refused with a clear reason', () => {
  const plan = planProjectFetch({ lockfileVersion: 1, dependencies: {} }, LINUX);
  assert.match(plan.unsupported[0], /lockfileVersion 1/);
});

test('file: tarballs are copied in from the project', () => {
  const plan = planProjectFetch(lockOf({ 'node_modules/v': { version: '1.0.0', resolved: 'file:vendor/v-1.0.0.tgz' } }), LINUX);
  assert.deepEqual(plan.localTarballs, ['vendor/v-1.0.0.tgz']);
});

// ---- prepareProject ---------------------------------------------------------------------------

function fakeProject(lock) {
  const root = mkdtempSync(join(tmpdir(), 'taster-test-project-'));
  const project = join(root, 'project');
  const installDir = join(root, 'install');
  const cacheDir = join(root, 'cache');
  for (const d of [project, installDir, cacheDir]) mkdirSync(d);
  writeFileSync(join(project, 'package.json'), JSON.stringify({ name: 'app', version: '1.0.0' }));
  if (lock) writeFileSync(join(project, 'package-lock.json'), JSON.stringify(lock));
  return { root, project, installDir, cacheDir };
}

test('a file: dependency outside the project is refused, so check cannot be used to copy host files', () => {
  const p = fakeProject(lockOf({ 'node_modules/x': { version: '1.0.0', resolved: 'file:../secret.tgz' } }));
  writeFileSync(join(p.root, 'secret.tgz'), 'not really a tarball');
  const calls = [];
  assert.throws(
    () => prepareProject({ projectDir: p.project, installDir: p.installDir, cacheDir: p.cacheDir, npm: (a) => calls.push(a) }),
    /outside the project directory/,
  );
  assert.equal(existsSync(join(p.root, 'install', '..', 'secret.tgz')) && calls.length, 0, 'nothing downloaded');
});

test('only package.json and the lockfile are copied in: not .npmrc (tokens) or .env (secrets)', () => {
  const p = fakeProject(lockOf({}));
  writeFileSync(join(p.project, '.npmrc'), '//registry.npmjs.org/:_authToken=secret');
  writeFileSync(join(p.project, '.env'), 'API_KEY=secret');
  prepareProject({ projectDir: p.project, installDir: p.installDir, cacheDir: p.cacheDir, npm: () => {} });
  assert.ok(existsSync(join(p.installDir, 'package.json')));
  assert.ok(existsSync(join(p.installDir, 'package-lock.json')));
  assert.ok(!existsSync(join(p.installDir, '.npmrc')));
  assert.ok(!existsSync(join(p.installDir, '.env')));
});

test('no lockfile: one is generated with --package-lock-only --ignore-scripts, and a note says so', () => {
  const p = fakeProject(null);
  const calls = [];
  const npm = (args, cwd) => { calls.push(args); writeFileSync(join(cwd, 'package-lock.json'), JSON.stringify(lockOf({}))); };
  const r = prepareProject({ projectDir: p.project, installDir: p.installDir, cacheDir: p.cacheDir, npm });
  assert.equal(r.lockGenerated, true);
  assert.ok(calls[0].includes('--package-lock-only') && calls[0].includes('--ignore-scripts'));
  assert.match(r.notes[0], /no package-lock\.json/);
});

test('registry downloads go through `npm cache add` (stores the tarball, never extracts or runs it)', () => {
  const p = fakeProject(lockOf({ 'node_modules/a': reg('a'), 'node_modules/b': reg('b') }));
  const calls = [];
  prepareProject({ projectDir: p.project, installDir: p.installDir, cacheDir: p.cacheDir, npm: (a) => calls.push(a) });
  assert.deepEqual(calls, [['cache', 'add', reg('a').resolved, reg('b').resolved]]);
});

// ---- outcome: a check that could not run is never a PASS --------------------------------------

const V = (verdict) => ({ verdict, findings: [], notes: [] });

test('outcome: SAFE only when the install succeeded AND was traced', () => {
  assert.equal(outcome({ installError: undefined, traced: true, verdict: V('SAFE') }), 'PASS');
  assert.equal(outcome({ installError: 'npm exited with code 127', traced: true, verdict: V('SAFE') }), 'FAILED');
  assert.equal(outcome({ installError: undefined, traced: false, verdict: null }), 'FAILED');
  assert.equal(outcome({ installError: undefined, traced: true, verdict: null }), 'FAILED');
});

test('outcome: malicious wins even if the install then failed; suspicious asks for review', () => {
  assert.equal(outcome({ installError: 'npm exited with code 1', traced: true, verdict: V('MALICIOUS') }), 'BLOCKED');
  assert.equal(outcome({ installError: undefined, traced: true, verdict: V('SUSPICIOUS') }), 'REVIEW');
  assert.deepEqual(EXIT, { PASS: 0, BLOCKED: 1, REVIEW: 2, FAILED: 3 });
});

test('outcome: an UNKNOWN verdict (judge saw a failed install and found nothing) is FAILED, never PASS', () => {
  assert.equal(outcome({ installError: undefined, traced: true, verdict: V('UNKNOWN') }), 'FAILED');
});

test('findings from an unidentified script get their own row instead of disappearing', () => {
  const rows = findingsByScript(
    [{ pid: 1, package: 'esbuild', event: 'postinstall' }],
    [{ origin: 'lifecycle:unknown', severity: 'HIGH', rule: 'CRED_ACCESS', summary: 's' }],
  );
  assert.equal(rows.length, 2);
  assert.equal(rows[0].findings.length, 0);
  assert.equal(rows[1].origin, 'lifecycle:unknown');
  assert.equal(rows[1].package, null);
});

test('printable: package-controlled text cannot inject terminal escape sequences', () => {
  assert.equal(printable('evil\x1b[2Jpkg\n'), 'evil\\x1b[2Jpkg\\x0a');
});

// ---- live: the whole flow, on local tarballs only (no network needed) -------------------------

const hasStrace = spawnSync('strace', ['-V']).status === 0;
const CLI = fileURLToPath(new URL('../src/cli/taster.js', import.meta.url));
const fixture = (name) => fileURLToPath(new URL(`./fixtures/${name}`, import.meta.url));

/** A project whose only dependency is one packed fixture, referenced as a file: tarball. */
function projectWith(fixtureName) {
  const dir = mkdtempSync(join(tmpdir(), 'taster-test-check-'));
  mkdirSync(join(dir, 'vendor'));
  const tgz = packFixture(fixture(fixtureName), join(dir, 'vendor'));
  writeFileSync(join(dir, 'package.json'), JSON.stringify({ name: 'app', version: '1.0.0', dependencies: { dep: `file:vendor/${basename(tgz)}` } }));
  return dir;
}
const runCheck = (dir) => {
  const r = spawnSync(process.execPath, [CLI, 'check', dir, '--json', '--no-llm'], { encoding: 'utf8' });
  return { status: r.status, out: JSON.parse(r.stdout) };
};

test('live: a project with a hostile dependency is BLOCKED (exit 1), blamed on that dependency',
  { skip: !hasStrace && 'strace not installed' }, () => {
    const { status, out } = runCheck(projectWith('dep-hostile-top'));
    assert.equal(out.outcome, 'BLOCKED', JSON.stringify(out.error));
    assert.equal(status, EXIT.BLOCKED);
    assert.ok(out.verdict.findings.some((f) => f.rule === 'CRED_ACCESS' && f.origin === 'lifecycle:taster-evil-dep:postinstall'));
  });

test('live: a project with a harmless dependency PASSES (exit 0)',
  { skip: !hasStrace && 'strace not installed' }, () => {
    const { status, out } = runCheck(projectWith('hello-pkg'));
    assert.equal(out.outcome, 'PASS', JSON.stringify(out));
    assert.equal(status, EXIT.PASS);
    assert.ok(out.scriptsRun.length > 0, 'the fixture has an install script, so something was actually traced');
  });
