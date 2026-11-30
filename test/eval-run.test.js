// Running ONE sample: build a one-dependency project around its tarball, run the real pipeline on it (here a fake
// one: the real run is the VM's job), capture what Jev was given for the sample, save the report, clean the scratch
// directories (they hold malware), and ALWAYS return a row. Nothing here executes a sample.
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { isScratch, runSample, SAMPLE_ALIAS } from '../src/eval/run.js';
import { EVAL_ROW_SHAPE } from '../src/eval/types.js';
import { extractFeatures } from '../src/jev/features.js';
import { jevJudge } from '../src/jev/jev.js';

const base = mkdtempSync(join(tmpdir(), 'taster-evalrun-test-'));
test.after(() => rmSync(base, { recursive: true, force: true }));
let n = 0;
const fresh = (what) => { const d = join(base, `${what}-${++n}`); mkdirSync(d, { recursive: true }); return d; };

const draw = (o = {}) => ({ id: 'npm:evil@1.0.0', name: 'evil', version: '1.0.0', label: 'malicious', subtype: 'malicious_intent', ...o });
const tarball = () => { const f = join(fresh('tgz'), 'evil-1.0.0.tgz'); writeFileSync(f, 'pretend tarball bytes'); return f; };
const fetched = (o = {}) => ({ id: 'npm:evil@1.0.0', status: 'ok', tarball: tarball(), lifecycle: { preinstall: false, install: false, postinstall: true }, ...o });
const verdict = (v, findings = []) => ({ verdict: v, findings, notes: [] });
const reason = (outcome, stage) => ({ outcome, stage, package: 'sample@1.0.0', why: 'because' });
const report = (outcome, reasons, workDir) => ({ outcome, reasons, workDir, packages: [{ name: 'sample', version: '1.0.0', jev: null }] });

/** A fake checkProject: records what it was given (and what the project looked like at that moment), then answers. */
function fakeCheck(impl) {
  const calls = [];
  const fn = async (dir, opts) => {
    calls.push({ dir, opts, pkg: JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8')), tgz: readFileSync(join(dir, 'vendor', 'sample.tgz'), 'utf8'), had: readdirSync(dir).sort() });
    return impl(dir, opts, calls.length);
  };
  fn.calls = calls;
  return fn;
}
const mkWork = () => { const d = fresh('work'); writeFileSync(join(d, 'report.json'), '{}'); return d; };
const go = (over = {}) => runSample({ draw: draw(), fetched: fetched(), outDir: fresh('out'), ...over });

test('a sample that was not fetched never reaches the pipeline and never creates anything', async () => {
  const check = fakeCheck(() => { throw new Error('should not run'); });
  const out = fresh('out');
  // The record even carries a tarball path that exists: only the status may keep it from running.
  const r = await runSample({ draw: draw(), fetched: { id: 'npm:evil@1.0.0', status: 'fetch-failed', stage: 'unzip', reason: 'bad password', tarball: tarball() }, outDir: out, deps: { checkProject: check } });
  assert.equal(check.calls.length, 0);
  assert.equal(r.elapsedMs, 0);
  assert.deepEqual([r.category, r.errorKind, r.error], ['could-not-run', 'fetch', 'unzip: bad password']);
  assert.deepEqual(readdirSync(out), [], 'no directories left behind');
});

test('the project around the sample: one dependency under the fixed alias, the tarball copied in byte for byte', async () => {
  assert.equal(SAMPLE_ALIAS, 'sample');
  const check = fakeCheck((_d, _o) => report('PASS', [], undefined));
  await go({ deps: { checkProject: check } });
  const c = check.calls[0];
  assert.deepEqual(c.pkg.dependencies, { sample: 'file:vendor/sample.tgz' });
  assert.equal(c.pkg.name, 'taster-eval-project');
  assert.equal(c.tgz, 'pretend tarball bytes');
  assert.deepEqual(c.had, ['package.json', 'vendor']);
  assert.equal(Object.keys(c.pkg).sort().join(), 'dependencies,name,private,version', 'nothing else in the manifest: no scripts, nothing that would run');
  assert.equal(c.pkg.private, true);
});

test('the real name never reaches package.json: a hostile or scoped name cannot affect any path', async () => {
  const check = fakeCheck(() => report('PASS', [], undefined));
  await go({ draw: draw({ name: '../../etc/evil\u001b[2J', id: 'npm:../../x@1' }), deps: { checkProject: check } });
  assert.doesNotMatch(JSON.stringify(check.calls[0].pkg), /etc|evil/);
});

test('options: the model is off by default and on when asked; the sandbox override passes through; --no-llm is the default arm', async () => {
  const check = fakeCheck(() => report('PASS', [], undefined));
  await go({ deps: { checkProject: check } });
  await go({ llm: true, sandbox: { fake: 1 }, deps: { checkProject: check } });
  assert.equal(check.calls[0].opts.llm, false);
  assert.equal(check.calls[1].opts.llm, true);
  assert.equal(check.calls[0].opts.sandbox, undefined);
  assert.deepEqual(check.calls[1].opts.sandbox, { fake: 1 });
  assert.equal(typeof check.calls[0].opts.deps.jevJudge, 'function');
});

test('the row comes from the report; the report is saved under the output directory and the row points at that copy', async () => {
  const work = mkWork();
  const rep = report('BLOCKED', [reason('BLOCKED', 'exercise')], work);
  const out = fresh('out');
  const r = await runSample({ draw: draw(), fetched: fetched(), outDir: out, deps: { checkProject: fakeCheck(() => rep) } });
  assert.deepEqual([r.outcome, r.category, r.decidedBy, r.byStage.exercise], ['BLOCKED', 'detected', 'exercise', 'BLOCKED']);
  assert.ok(r.reportPath.startsWith(join(out, 'reports') + '/'), r.reportPath);
  assert.ok(r.reportPath.endsWith('.json'));
  assert.deepEqual(JSON.parse(readFileSync(r.reportPath, 'utf8')), rep);
  assert.deepEqual(Object.keys(r).sort(), [...EVAL_ROW_SHAPE.top].sort());
});

test('a hostile sample id cannot make the report land outside the output directory', async () => {
  const out = fresh('out');
  const r = await runSample({ draw: draw({ id: 'npm:../../../tmp/x\u0000y@1' }), fetched: fetched(), outDir: out, deps: { checkProject: fakeCheck(() => report('PASS', [], undefined)) } });
  assert.ok(r.reportPath.startsWith(join(out, 'reports') + '/'));
  assert.doesNotMatch(r.reportPath.slice(out.length), /\.\./);
  assert.equal(readdirSync(join(out, 'reports')).length, 1);
});

test('two samples never share a report file, and the same sample gets the same file again (a rerun overwrites)', async () => {
  const out = fresh('out');
  const run = (id) => runSample({ draw: draw({ id }), fetched: fetched(), outDir: out, deps: { checkProject: fakeCheck(() => report('PASS', [], undefined)) } });
  const a = await run('npm:a@1'), b = await run('npm:a_1'), a2 = await run('npm:a@1');
  assert.notEqual(a.reportPath, b.reportPath, 'ids that sanitize alike still differ (the name carries a hash)');
  assert.equal(a.reportPath, a2.reportPath);
});

test('scratch is deleted afterwards (the project and the pipeline\'s work directory), unless --keep', async () => {
  const work = mkWork();
  let projectDir;
  await go({ deps: { checkProject: fakeCheck((d) => { projectDir = d; return report('PASS', [], work); }) } });
  assert.equal(existsSync(projectDir), false, 'the project directory is gone');
  assert.equal(existsSync(work), false, 'the work directory is gone');

  const work2 = mkWork();
  const logs = [];
  await go({ keep: true, log: (l) => logs.push(l), deps: { checkProject: fakeCheck((d) => { projectDir = d; return report('PASS', [], work2); }) } });
  assert.equal(existsSync(projectDir), true);
  assert.equal(existsSync(work2), true);
  assert.ok(logs.some((l) => l.includes(projectDir) && l.includes(work2)), logs.join('|'));
});

test('scratch is cleaned even when the pipeline throws, and a thrown error is a could-not-run row, not a crash', async () => {
  let projectDir;
  const r = await go({ deps: { checkProject: fakeCheck((d) => { projectDir = d; throw new Error('npm exploded\u001b[2J'); }) } });
  assert.equal(existsSync(projectDir), false);
  assert.deepEqual([r.category, r.errorKind, r.reportPath, r.outcome], ['could-not-run', 'run', null, null]);
  assert.equal(r.error, 'npm exploded?[2J');
});

test('isScratch: only a path strictly inside the temp directory, normalized, may be deleted', () => {
  const t = tmpdir();
  assert.equal(isScratch(join(t, 'taster-install-x')), true);
  assert.equal(isScratch(join(t, 'a', 'b')), true);
  for (const bad of [t, `${t}/`, `${t}x/y`, '/etc/passwd', '/', '', 'relative/path', `${t}/../etc`, `${t}/a/../../etc`, undefined, null, 5, {}]) assert.equal(isScratch(bad), false, String(bad));
});

test('a work directory outside the temp directory is never deleted, whatever the report says', async () => {
  const outside = mkdtempSync(join(process.cwd(), '.evalrun-outside-'));
  try {
    writeFileSync(join(outside, 'keep.txt'), 'x');
    await go({ deps: { checkProject: fakeCheck(() => report('PASS', [], outside)) } });
    assert.equal(existsSync(join(outside, 'keep.txt')), true);
  } finally { rmSync(outside, { recursive: true, force: true }); }
});

test('the elapsed time is measured around the whole run', async () => {
  let t = 1000;
  const now = () => (t += 2500);
  const r = await go({ deps: { checkProject: fakeCheck(() => report('PASS', [], undefined)), now } });
  assert.equal(r.elapsedMs, 2500);
});

// ---- Jev: capturing what it was given for the sample ---------------------------------------------------
test('Jev is wrapped: the real judgment still happens, and the inputs for the sample (not other packages) become the row\'s feature vector', async () => {
  const sampleInputs = { rulesVerdict: verdict('MALICIOUS', [{ rule: 'CRED_ACCESS', severity: 'HIGH', origin: 'x', summary: 's', evidence: [] }]) };
  const otherInputs = { rulesVerdict: verdict('SAFE') };
  let results;
  const check = fakeCheck(async (_d, opts) => {
    const other = opts.deps.jevJudge(otherInputs, { package: { name: 'other', version: '1' } });
    const mine = opts.deps.jevJudge(sampleInputs, { package: { name: 'sample', version: '1.0.0' } });
    results = { other, mine };
    return report('BLOCKED', [reason('BLOCKED', 'install')], undefined);
  });
  const r = await go({ deps: { checkProject: check } });
  assert.deepEqual(results.mine, jevJudge(sampleInputs), 'the wrapper returns exactly what jevJudge returns');
  assert.equal(results.other.rules.verdict, 'SAFE');
  assert.deepEqual(r.jev.features, extractFeatures(sampleInputs).byName);
  assert.equal(r.jev.rulesVerdict, 'MALICIOUS');
});

test('a Jev call that throws still leaves its inputs in the row (the training row must not vanish with the crash)', async () => {
  const bad = { rulesVerdict: verdict('UNKNOWN') };
  const check = fakeCheck(async (_d, opts) => {
    assert.throws(() => opts.deps.jevJudge(bad, { package: { name: 'sample', version: '1' } }), /UNKNOWN/);
    return report('FAILED', [reason('FAILED', 'jev')], undefined);
  });
  const r = await go({ deps: { checkProject: check } });
  assert.equal(r.jev.rulesVerdict, 'UNKNOWN');
});

test('no Jev call for the sample means no Jev block; inputs that cannot be turned into features drop the block, not the row', async () => {
  const noCall = await go({ deps: { checkProject: fakeCheck(async (_d, o) => { o.deps.jevJudge({ rulesVerdict: verdict('SAFE') }, { package: { name: 'other', version: '1' } }); return report('PASS', [], undefined); }) } });
  assert.equal(noCall.jev, null);
  const noOpts = await go({ deps: { checkProject: fakeCheck(async (_d, o) => { o.deps.jevJudge({ rulesVerdict: verdict('SAFE') }); return report('PASS', [], undefined); }) } });
  assert.equal(noOpts.jev, null, 'a call without a package name is nobody\'s');
  const broken = await go({ deps: { checkProject: fakeCheck(async (_d, o) => {
    try { o.deps.jevJudge({ rulesVerdict: verdict('SAFE'), installEvidence: { source: 'exercise', processes: [], files: [], network: [], dns: [], stats: {} } }, { package: { name: 'sample', version: '1' } }); } catch { /* the pipeline records it */ }
    return report('PASS', [], undefined);
  }) } });
  assert.equal(broken.category, 'missed', 'the row is still produced');
  assert.equal(broken.jev, null);
});

test('a report that cannot be saved still gives a row (with no report path), never a crash', async () => {
  const out = fresh('out');
  writeFileSync(join(out, 'reports'), 'a file where the directory should be');
  const r = await runSample({ draw: draw(), fetched: fetched(), outDir: out, deps: { checkProject: fakeCheck(() => report('BLOCKED', [reason('BLOCKED', 'install')], undefined)) } });
  assert.deepEqual([r.category, r.reportPath], ['detected', null]);
});

test('the injected Jev judge is the one called, with the same options the pipeline gave it', async () => {
  const seen = [];
  const spy = (inputs, o) => { seen.push([inputs, o]); return { decision: 'ALLOW' }; };
  const inputs = { rulesVerdict: verdict('SAFE') }, o = { package: { name: 'sample', version: '1.0.0' }, topK: 2 };
  let got;
  await go({ deps: { jevJudge: spy, checkProject: fakeCheck(async (_d, opts) => { got = opts.deps.jevJudge(inputs, o); return report('PASS', [], undefined); }) } });
  assert.deepEqual(got, { decision: 'ALLOW' });
  assert.deepEqual(seen, [[inputs, o]]);
});

test('the report file name is readable (a hash, then the sanitized id) and bounded however long the id is', async () => {
  const out = fresh('out');
  const run = (id) => runSample({ draw: draw({ id }), fetched: fetched(), outDir: out, deps: { checkProject: fakeCheck(() => report('PASS', [], undefined)) } });
  const normal = await run('npm:evil@1.0.0');
  assert.match(normal.reportPath.split('/').at(-1), /^[0-9a-f]{12}-npm_evil_1\.0\.0\.json$/);
  const long = await run(`npm:${'x'.repeat(5000)}@1`);
  assert.ok(long.reportPath.split('/').at(-1).length <= 12 + 1 + 60 + 5, long.reportPath.length);
});
