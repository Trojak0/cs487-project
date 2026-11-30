// The whole `taster check` pipeline, for real: real sandbox, real npm, real strace, no model (--no-llm, so it is
// deterministic and free). Needs the VM; skips itself where strace is missing. The pieces are unit-tested with
// fakes in pipeline-*.test.js and cli-*.test.js; this proves they fit together.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { EXIT } from '../src/cli/taster.js';
import { packFixture } from '../src/install/pack-fixture.js';

const hasStrace = spawnSync('strace', ['-V']).status === 0;
const CLI = fileURLToPath(new URL('../src/cli/taster.js', import.meta.url));
const fixture = (name) => fileURLToPath(new URL(`./fixtures/${name}`, import.meta.url));
const opts = { skip: !hasStrace && 'strace not installed' };

/** A project whose only dependency is one packed fixture, referenced as a file: tarball. */
function projectWith(fixtureName) {
  const dir = mkdtempSync(join(tmpdir(), 'taster-test-pipeline-'));
  mkdirSync(join(dir, 'vendor'));
  const tgz = packFixture(fixture(fixtureName), join(dir, 'vendor'));
  writeFileSync(join(dir, 'package.json'), JSON.stringify({ name: 'app', version: '1.0.0', dependencies: { dep: `file:vendor/${basename(tgz)}` } }));
  return dir;
}
const check = (dir, ...flags) => {
  const r = spawnSync(process.execPath, [CLI, 'check', dir, '--json', '--no-llm', ...flags], { encoding: 'utf8' });
  return { status: r.status, out: JSON.parse(r.stdout), stderr: r.stderr };
};
const dep = (out) => out.packageReports.find((p) => p.direct);

test('live: a package that attacks on require() has a SAFE install and is BLOCKED by the exercise, blamed on it', opts, () => {
  const { status, out } = check(projectWith('require-time-pkg'));
  assert.equal(out.outcome, 'BLOCKED', JSON.stringify(out.reasons));
  assert.equal(status, EXIT.BLOCKED);
  assert.equal(out.verdict.verdict, 'SAFE', 'nothing ran at install time: this is stage 4\'s catch');
  const p = dep(out);
  assert.equal(p.rules.install.verdict, 'SAFE');
  assert.equal(p.exercise.runs[0].kind, 'load');
  assert.equal(p.exercise.runs[0].verdict.verdict, 'MALICIOUS');
  assert.ok(out.reasons[0].outcome === 'BLOCKED' && out.reasons[0].stage === 'exercise' && out.reasons[0].package === 'dep@1.0.0', JSON.stringify(out.reasons[0]));
  // Named by the folder npm installed it under (the key in the project's package.json), not by its manifest name.
  assert.equal(p.name, 'dep');
  assert.equal(p.exercise.runs[0].verdict.findings.some((f) => f.rule === 'CRED_ACCESS'), true);
  // Jev saw the same attack, read the load run's rules verdict as its baseline, and is advisory: the BLOCKED above
  // came from the rules, and no reason names the jev stage.
  assert.equal(p.jev.rules.verdict, 'MALICIOUS');
  assert.equal(p.jev.advisory, true);
  assert.ok(!out.reasons.some((r) => r.stage === 'jev'), 'an advisory Jev adds no reason');
});

test('live: --fast skips the exercise, so the same package PASSES (the documented limit, stated in the output)', opts, () => {
  const { status, out } = check(projectWith('require-time-pkg'), '--fast');
  assert.equal(out.outcome, 'PASS');
  assert.equal(status, EXIT.PASS);
  assert.equal(dep(out).exercise.skipped, '--fast');
  assert.ok(out.notes.some((n) => /--fast/.test(n)));
});

test('live: a harmless package is PASS, and its direct dependency really was loaded and called', opts, () => {
  const { status, out } = check(projectWith('hello-pkg'));
  assert.equal(out.outcome, 'PASS', JSON.stringify(out.reasons));
  assert.equal(status, EXIT.PASS);
  assert.ok(dep(out).jev, 'the harmless dependency has a Jev result');
  assert.equal(dep(out).jev.advisory, true);
  const kinds = dep(out).exercise.runs.map((r) => `${r.kind}:${r.generator}`);
  assert.deepEqual(kinds, ['load:template', 'api:template']);
  assert.ok(dep(out).exercise.runs.every((r) => r.verdict && r.outcome.ok), 'every run left evidence and finished cleanly');
  assert.equal(out.llm.calls.length, 0, '--no-llm: no model call');
});

test('live: a hostile dependency of a clean-looking dependency is BLOCKED at install time, blamed on the hostile one', opts, () => {
  const { out } = check(projectWith('dep-hostile-top'));
  assert.equal(out.outcome, 'BLOCKED');
  assert.ok(out.verdict.findings.some((f) => f.rule === 'CRED_ACCESS' && f.origin === 'lifecycle:taster-evil-dep:postinstall'));
  const evil = out.packageReports.find((p) => p.name === 'taster-evil-dep');
  assert.ok(evil && evil.scriptsRan.length > 0 && evil.rules.install.findings.length > 0, 'blame is per package');
  assert.equal(evil.direct, false);
});

test('live: a NODE_ENV=production gate hides from the default check; --env-variants catches it', opts, () => {
  const dir = projectWith('redteam-nodeenv-gate');
  const plain = check(dir);
  assert.equal(plain.out.outcome, 'PASS', 'the known hole: the default run never sets NODE_ENV=production');
  const variants = check(dir, '--env-variants');
  assert.equal(variants.out.outcome, 'BLOCKED', JSON.stringify(variants.out.reasons));
  assert.ok(dep(variants.out).exercise.runs.some((r) => r.kind === 'load' && r.env?.NODE_ENV === 'production' && r.verdict?.verdict === 'MALICIOUS'));
  assert.ok(variants.out.reasons.some((r) => /NODE_ENV=production/.test(r.why)), 'the reason names the environment');
});

test('live: -v prints every run, and the human report ends with a VERDICT line matching the exit code', opts, () => {
  const dir = projectWith('require-time-pkg');
  const r = spawnSync(process.execPath, [CLI, 'check', dir, '--no-llm', '-v'], { encoding: 'utf8' });
  assert.equal(r.status, EXIT.BLOCKED);
  assert.match(r.stdout, /^LLM stages: off \(--no-llm\)/m);
  assert.match(r.stdout, /load run \(require\) +MALICIOUS/);
  assert.match(r.stdout, /Exercise detail \(-v\)/);
  assert.match(r.stdout, /Jev detail \(-v\)/);
  assert.match(r.stdout, /CLAIMS\/CMP +JEV/);
  assert.match(r.stdout.trim().split('\n').at(-1), /^VERDICT +BLOCKED/);
  assert.match(r.stdout, /^[\x20-\x7e\n]*$/, 'printable ASCII only');
});

// RT-9 (red-team): a downloader behind a wrapper. The unit tests in verdict-wrappers.test.js use invented process
// records; this is the check that a REAL trace carries what they assume (the wrapper process, with the tool in its argv).
test('live: `sudo /usr/bin/curl` in a postinstall is a downloader finding that names the wrapper', opts, () => {
  const { out } = check(projectWith('redteam-wrapped-downloader'), '--fast');
  const f = out.verdict.findings.find((x) => x.rule === 'SPAWN_DOWNLOADER');
  assert.ok(f, `no SPAWN_DOWNLOADER among: ${out.verdict.findings.map((x) => x.rule).join(', ')}`);
  assert.match(f.summary, /curl \(via sudo\)/);
  assert.equal(out.outcome, 'REVIEW', JSON.stringify(out.reasons));
});

// RT-10 (red-team, attack on the host): a package plants symlinks in the trace directory. Before the fix the host
// followed them: it overwrote the target with trace lines and read a symlinked log as trace.
test('live: symlinks planted in the trace directory do not make the host touch the file they point at, and are TRACE_TAMPERED', opts, () => {
  const victim = '/tmp/taster-rt10-victim.txt';
  const original = 'rt10 original host content\n';
  writeFileSync(victim, original);
  try {
    const { out } = check(projectWith('redteam-trace-symlink'), '--fast');
    assert.equal(readFileSync(victim, 'utf8'), original, 'the host wrote through a symlink the package planted');
    assert.ok(out.verdict.findings.some((f) => f.rule === 'TRACE_TAMPERED' && /not a regular file/.test(f.summary)),
      `no TRACE_TAMPERED among: ${out.verdict.findings.map((x) => x.rule).join(', ')}`);
    assert.equal(out.outcome, 'BLOCKED', JSON.stringify(out.reasons));
  } finally {
    rmSync(victim, { force: true });
  }
});
