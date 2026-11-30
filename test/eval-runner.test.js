// The evaluation loop: samples one at a time, a results file written after every sample, resume, refusing to
// mix runs, refusing to start without a usable sandbox. runSample is faked here; the real run is the VM's.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { printable } from '../src/cli/render.js';
import { buildRow } from '../src/eval/result.js';
import { defaultSandboxCheck, defaultToolVersion, parseEvalArgs, runEval } from '../src/eval/runner.js';
import { FEATURE_VERSION } from '../src/jev/features.js';

const base = mkdtempSync(join(tmpdir(), 'taster-evalrunner-test-'));
test.after(() => rmSync(base, { recursive: true, force: true }));
let n = 0;
const fresh = () => { const d = join(base, `o${++n}`); mkdirSync(d, { recursive: true }); return d; };

const sample = (i, o = {}) => ({ id: `npm:p${i}@1.0.0`, name: `p${i}`, version: '1.0.0', label: 'malicious', subtype: 'malicious_intent', ...o });
const mkDraw = (k = 4, o = {}) => ({ seed: 'seed-1', datasetCommit: 'abc123', samples: Array.from({ length: k }, (_, i) => sample(i + 1)), ...o });
const mkFetched = (draw, o = {}) => ({ draw: { seed: draw.seed, datasetCommit: draw.datasetCommit }, results: draw.samples.map((s) => ({ id: s.id, status: 'ok', tarball: `/t/${s.name}.tgz`, lifecycle: { postinstall: true } })), ...o });
const rowFor = (s, outcome = 'PASS') => buildRow({ draw: s, fetched: { status: 'ok', lifecycle: { postinstall: true } }, report: { outcome, reasons: outcome === 'BLOCKED' ? [{ outcome, stage: 'install', package: 'sample@1.0.0', why: 'x' }] : [], workDir: undefined, packages: [] }, elapsedMs: 100 });
const ok = async () => ({ ok: true });
const C1 = 'a'.repeat(40), C2 = 'b'.repeat(40);
const ver = (commit = C1, dirty = false) => () => ({ commit, dirty });

/** A fake runSample: records every call, can look at the world while it "runs", answers from `outcomes`. */
function fakeRun({ outcomes = {}, during, throws = {} } = {}) {
  const calls = [];
  let active = 0, maxActive = 0;
  const fn = async (a) => {
    active++; maxActive = Math.max(maxActive, active);
    calls.push(a);
    try {
      await during?.(a, calls.length);
      await new Promise((r) => setImmediate(r));
      if (throws[a.draw.id]) throw throws[a.draw.id];
      return rowFor(a.draw, outcomes[a.draw.id] ?? 'PASS');
    } finally { active--; }
  };
  fn.calls = calls;
  Object.defineProperty(fn, 'maxActive', { get: () => maxActive });
  return fn;
}
const go = (over = {}) => {
  const draw = over.draw ?? mkDraw();
  const lines = [];
  const rs = over.runSample ?? fakeRun();
  return runEval({ draw, fetched: over.fetched ?? mkFetched(draw), outDir: over.outDir ?? fresh(), llm: false, log: (l) => lines.push(l), ...over, deps: { runSample: rs, sandboxCheck: ok, toolVersion: ver(), ...over.deps } })
    .then((r) => Object.assign(r, { lines, rs }));
};
const results = (dir) => JSON.parse(readFileSync(join(dir, 'results.json'), 'utf8'));

test('every sample runs once, in draw order, strictly one at a time', async () => {
  const r = await go();
  assert.deepEqual(r.rs.calls.map((c) => c.draw.id), ['npm:p1@1.0.0', 'npm:p2@1.0.0', 'npm:p3@1.0.0', 'npm:p4@1.0.0']);
  assert.equal(r.rs.maxActive, 1, 'never two samples at once: they share one sandbox host');
  assert.deepEqual(r.rows.map((x) => x.id), r.rs.calls.map((c) => c.draw.id));
  assert.deepEqual([r.ran, r.skipped, r.total, r.stopped], [4, 0, 4, false]);
});

test('each call gets its own draw row and fetch record, the model flag, --keep, the output directory and the log', async () => {
  const draw = mkDraw(2);
  const fetched = mkFetched(draw);
  const out = fresh();
  const rs = fakeRun();
  const log = () => {};
  await runEval({ draw, fetched, outDir: out, llm: true, keep: true, log, deps: { runSample: rs, sandboxCheck: ok, toolVersion: ver() } });
  const [a, b] = rs.calls;
  assert.equal(a.draw, draw.samples[0]);
  assert.equal(a.fetched, fetched.results[0]);
  assert.equal(b.fetched, fetched.results[1]);
  assert.deepEqual([a.llm, a.keep, a.outDir], [true, true, out]);
  assert.equal(typeof a.log, 'function');
  const d = await go({ runSample: fakeRun() });
  assert.deepEqual([d.rs.calls[0].llm, d.rs.calls[0].keep], [false, false]);
});

test('a sample with no fetch record is still run (as a could-not-run row), not skipped silently', async () => {
  const draw = mkDraw(2);
  const fetched = mkFetched(draw);
  fetched.results.pop();
  const r = await go({ draw, fetched });
  assert.equal(r.rs.calls.length, 2);
  assert.equal(r.rs.calls[1].fetched, undefined);
});

test('results.json is written after EVERY sample, in a fixed shape, with no temp file left behind', async () => {
  const out = fresh();
  const seen = [];
  const rs = fakeRun({ during: (a, k) => { if (k > 1) seen.push(results(out).rows.length); } });
  await go({ outDir: out, runSample: rs });
  assert.deepEqual(seen, [1, 2, 3], 'before sample k the file already holds the k-1 finished ones');
  const f = results(out);
  assert.deepEqual(Object.keys(f).sort(), ['arm', 'draw', 'featureVersion', 'rows', 'startedAt', 'tool', 'version']);
  assert.deepEqual([f.version, f.arm, f.featureVersion], [2, 'no-llm', FEATURE_VERSION]);
  assert.deepEqual(f.tool, { commit: C1, dirty: false });
  assert.deepEqual(f.draw, { seed: 'seed-1', datasetCommit: 'abc123' });
  assert.equal(f.rows.length, 4);
  assert.match(f.startedAt, /^\d{4}-\d\d-\d\dT/);
  assert.deepEqual(readdirSync(out), ['results.json']);
});

test('the arm is named after the model flag', async () => {
  const out = fresh();
  await go({ outDir: out, llm: true });
  assert.equal(results(out).arm, 'llm');
});

test('resume: a second run does only what is left, keeps the earlier rows and keeps draw order', async () => {
  const out = fresh();
  await go({ outDir: out, limit: 2 });
  assert.equal(results(out).rows.length, 2);
  const r = await go({ outDir: out });
  assert.deepEqual(r.rs.calls.map((c) => c.draw.id), ['npm:p3@1.0.0', 'npm:p4@1.0.0']);
  assert.deepEqual([r.ran, r.skipped, r.total], [2, 2, 4]);
  assert.deepEqual(results(out).rows.map((x) => x.id), ['npm:p1@1.0.0', 'npm:p2@1.0.0', 'npm:p3@1.0.0', 'npm:p4@1.0.0']);
  assert.equal(results(out).startedAt, results(out).startedAt);
  const again = await go({ outDir: out });
  assert.deepEqual([again.ran, again.skipped, again.rs.calls.length], [0, 4, 0], 'nothing left: nothing runs');
});

test('resume keeps the original start time', async () => {
  const out = fresh();
  await go({ outDir: out, limit: 1 });
  const first = results(out).startedAt;
  await new Promise((r) => setTimeout(r, 5));
  await go({ outDir: out });
  assert.equal(results(out).startedAt, first);
});

test('--retry-failed re-runs could-not-run rows and replaces them in place; without it they stay', async () => {
  const out = fresh();
  const draw = mkDraw(3);
  const first = fakeRun({ throws: { 'npm:p2@1.0.0': new Error('flaky') } });
  await go({ draw, outDir: out, runSample: first });
  assert.equal(results(out).rows[1].category, 'could-not-run');
  const keep = await go({ draw, outDir: out });
  assert.equal(keep.rs.calls.length, 0);
  assert.equal(results(out).rows[1].category, 'could-not-run');
  const retry = await go({ draw, outDir: out, retryFailed: true, runSample: fakeRun({ outcomes: { 'npm:p2@1.0.0': 'BLOCKED' } }) });
  assert.deepEqual(retry.rs.calls.map((c) => c.draw.id), ['npm:p2@1.0.0']);
  assert.deepEqual(results(out).rows.map((x) => [x.id, x.category]), [['npm:p1@1.0.0', 'missed'], ['npm:p2@1.0.0', 'detected'], ['npm:p3@1.0.0', 'missed']]);
});

test('a runSample that throws anyway becomes a could-not-run row and the loop goes on', async () => {
  const r = await go({ runSample: fakeRun({ throws: { 'npm:p2@1.0.0': new Error('surprise\u001b[2J') } }) });
  assert.equal(r.rows.length, 4);
  const bad = r.rows[1];
  assert.deepEqual([bad.category, bad.errorKind, bad.error], ['could-not-run', 'run', 'surprise?[2J']);
  assert.equal(r.rows[2].category, 'missed');
});

test('it will not mix runs: another arm, another draw, a corrupt file or stray rows are refused and nothing is overwritten', async () => {
  const out = fresh();
  await go({ outDir: out, limit: 1 });
  const before = readFileSync(join(out, 'results.json'), 'utf8');
  const refusals = [
    [{ llm: true }, /arm/],
    [{ draw: mkDraw(4, { seed: 'other' }) }, /draw/],
    [{ draw: mkDraw(4, { datasetCommit: 'zzz' }) }, /draw/],
    [{ draw: { ...mkDraw(4), samples: mkDraw(4).samples.slice(1) } }, /not in this draw/],
  ];
  for (const [over, re] of refusals) {
    const rs = fakeRun();
    await assert.rejects(() => go({ outDir: out, runSample: rs, ...over }), re);
    assert.equal(rs.calls.length, 0);
    assert.equal(readFileSync(join(out, 'results.json'), 'utf8'), before);
  }
  writeFileSync(join(out, 'results.json'), '{not json');
  await assert.rejects(() => go({ outDir: out }), /results\.json/);
  assert.equal(readFileSync(join(out, 'results.json'), 'utf8'), '{not json', 'a file we cannot read is never overwritten');
  writeFileSync(join(out, 'results.json'), JSON.stringify({ version: 99, arm: 'no-llm', draw: { seed: 'seed-1', datasetCommit: 'abc123' }, rows: [] }));
  await assert.rejects(() => go({ outDir: out }), /version/);
});

test('fetch records from a different draw are refused: "the same draw" must mean the same files', async () => {
  const draw = mkDraw(2);
  await assert.rejects(() => go({ draw, fetched: mkFetched(draw, { draw: { seed: 'other', datasetCommit: 'abc123' } }) }), /fetched.*different draw/);
  await assert.rejects(() => go({ draw, fetched: mkFetched(draw, { draw: { seed: 'seed-1', datasetCommit: 'other' } }) }), /fetched.*different draw/);
});

test('a draw with a repeated id is refused (rows are keyed by id)', async () => {
  const draw = mkDraw(2);
  draw.samples[1] = { ...draw.samples[0] };
  await assert.rejects(() => go({ draw }), /repeated|duplicate/);
});

test('--limit runs only that many UNPROCESSED samples; a limit that is not a positive integer is refused', async () => {
  const r = await go({ limit: 3 });
  assert.equal(r.rs.calls.length, 3);
  assert.equal(r.rows.length, 3);
  for (const bad of [0, -1, 1.5, NaN, '2', Infinity]) await assert.rejects(() => go({ limit: bad }), /limit/, String(bad));
});

test('the sandbox check runs first: an unusable sandbox runs nothing and writes nothing, and says why', async () => {
  const out = fresh();
  const rs = fakeRun();
  await assert.rejects(() => go({ outDir: out, runSample: rs, deps: { sandboxCheck: async () => ({ ok: false, reason: 'bubblewrap missing' }) } }), /sandbox.*bubblewrap missing/);
  assert.equal(rs.calls.length, 0);
  assert.equal(existsSync(join(out, 'results.json')), false);
  await assert.rejects(() => go({ deps: { sandboxCheck: async () => { throw new Error('sdk exploded'); } } }), /sandbox.*sdk exploded/, 'a check that throws is also a refusal');
  await assert.rejects(() => go({ deps: { sandboxCheck: async () => undefined } }), /sandbox/, 'no answer is no');
});

test('a stop request lets the sample in flight finish, saves it, and returns stopped', async () => {
  const out = fresh();
  let k = 0;
  const r = await go({ outDir: out, shouldStop: () => ++k > 2 });
  assert.equal(r.stopped, true);
  assert.equal(r.rows.length, 2);
  assert.equal(results(out).rows.length, 2);
  const resumed = await go({ outDir: out });
  assert.equal(resumed.rs.calls.length, 2);
});

test('progress: one line per sample with its position in the draw, its category and its time', async () => {
  const r = await go({ runSample: fakeRun({ outcomes: { 'npm:p1@1.0.0': 'BLOCKED' } }), draw: mkDraw(2) });
  assert.match(r.lines[0], /^\[1\/2\] npm:p1@1\.0\.0 +detected \(BLOCKED, install\) +0\.1s$/);
  assert.match(r.lines[1], /^\[2\/2\] npm:p2@1\.0\.0 +missed \(PASS\) +0\.1s$/);
});

test('progress lines escape hostile text themselves, even if a row somehow arrives uncleaned', async () => {
  // buildRow already cleans, so a real row never carries an escape; this is the second layer, tested directly.
  const rs = async (a) => ({ ...rowFor(a.draw), id: 'x\u001b[2J\u0007y', category: 'missed\u001b' });
  const r = await go({ runSample: rs, draw: mkDraw(1) });
  assert.match(r.lines[0], /^\[1\/1\] x\\x1b\[2J\\x07y +missed\\x1b /);
  for (const l of r.lines) assert.equal(l, printable(l));
});

test('the log says what was skipped on a resume', async () => {
  const out = fresh();
  await go({ outDir: out, limit: 3 });
  const r = await go({ outDir: out });
  assert.ok(r.lines.some((l) => /3 of 4 already done/.test(l)), r.lines.join('|'));
  assert.match(r.lines.find((l) => l.startsWith('[4/4]')), /^\[4\/4\]/, 'positions are draw positions, not run positions');
});

// ---- arguments -------------------------------------------------------------------------------------------------
test('arguments: --fetched is required; the draw defaults; flags; an unknown option is an error, never a path', () => {
  const a = parseEvalArgs(['--fetched=/e']);
  assert.deepEqual(a, { fetched: '/e', out: undefined, draw: 'datasets/malicious-draw.json', llm: false, keep: false, retryFailed: false, limit: undefined });
  const b = parseEvalArgs(['--fetched=/e', '--out=/o', '--draw=/d.json', '--llm', '--keep', '--retry-failed', '--limit=5']);
  assert.deepEqual(b, { fetched: '/e', out: '/o', draw: '/d.json', llm: true, keep: true, retryFailed: true, limit: 5 });
  assert.throws(() => parseEvalArgs(['--fetched=/e', '--out=']), /--out/);
  assert.throws(() => parseEvalArgs([]), /--fetched/);
  assert.throws(() => parseEvalArgs(['--fetched=/e', '--lim=3']), /unknown option --lim=3/);
  assert.throws(() => parseEvalArgs(['--fetched=/e', 'stray']), /unknown option stray/);
  assert.throws(() => parseEvalArgs(['--fetched=/e', '--no-llm']), /unknown option --no-llm/, 'the no-model arm is the default, there is no flag to ask for it');
  for (const bad of ['--limit=0', '--limit=-2', '--limit=x', '--limit=1.5', '--limit=', '--limit=0x10', '--limit=1e2', '--limit= 5']) assert.throws(() => parseEvalArgs(['--fetched=/e', bad]), /limit/, bad);
  assert.throws(() => parseEvalArgs(['--fetched=']), /--fetched/);
});

// ---- the real sandbox check, with its two inputs injected -------------------------------------------------------
test('defaultSandboxCheck: ok only when the platform is supported AND strace is there, and it says which is missing', async () => {
  const sup = (isSupported, reason) => async () => ({ isSupported, reason });
  assert.deepEqual(await defaultSandboxCheck({ loadSupport: sup(true), hasStrace: () => true }), { ok: true });
  assert.deepEqual(await defaultSandboxCheck({ loadSupport: sup(false, 'no bwrap'), hasStrace: () => true }), { ok: false, reason: 'no bwrap' });
  assert.match((await defaultSandboxCheck({ loadSupport: sup(false), hasStrace: () => true })).reason, /not supported/);
  assert.deepEqual(await defaultSandboxCheck({ loadSupport: sup(true), hasStrace: () => false }), { ok: false, reason: 'strace is not installed' });
  const boom = await defaultSandboxCheck({ loadSupport: async () => { throw new Error('no sdk'); }, hasStrace: () => true });
  assert.equal(boom.ok, false);
  assert.match(boom.reason, /no sdk/);
  assert.equal((await defaultSandboxCheck({ loadSupport: async () => undefined, hasStrace: () => true })).ok, false, 'no answer is no');
});

// ---- more refusals and bookkeeping ------------------------------------------------------------------------------
test('a results file from another feature set, or without a rows array, is refused untouched', async () => {
  const out = fresh();
  await go({ outDir: out, limit: 1 });
  const good = results(out);
  for (const [bad, re] of [[{ ...good, featureVersion: 'jev-features-v0' }, /feature set/], [{ ...good, rows: undefined }, /has no rows array/]]) {
    writeFileSync(join(out, 'results.json'), JSON.stringify(bad));
    const before = readFileSync(join(out, 'results.json'), 'utf8');
    const rs = fakeRun();
    await assert.rejects(() => go({ outDir: out, runSample: rs }), re);
    assert.equal(rs.calls.length, 0);
    assert.equal(readFileSync(join(out, 'results.json'), 'utf8'), before);
  }
});

test('the saved rows are always in draw order, even if the file on disk was not', async () => {
  const out = fresh();
  await go({ outDir: out, limit: 3 });
  const f = results(out);
  f.rows.reverse();
  writeFileSync(join(out, 'results.json'), JSON.stringify(f));
  await go({ outDir: out });
  assert.deepEqual(results(out).rows.map((x) => x.id), ['npm:p1@1.0.0', 'npm:p2@1.0.0', 'npm:p3@1.0.0', 'npm:p4@1.0.0']);
});

test('an empty draw still leaves a results file behind (the run happened, and found nothing to do)', async () => {
  const out = fresh();
  const draw = mkDraw(0);
  const r = await go({ draw, outDir: out });
  assert.deepEqual([r.ran, r.total, r.rows.length], [0, 0, 0]);
  assert.deepEqual(results(out).rows, []);
});

test('the clock is injectable: start time and the time of a sample that threw come from it', async () => {
  let t = Date.UTC(2026, 10, 29, 12, 0, 0);
  const now = () => (t += 1000);
  const out = fresh();
  const draw = mkDraw(1);
  await go({ draw, outDir: out, deps: { now, runSample: fakeRun({ throws: { 'npm:p1@1.0.0': new Error('x') } }) } });
  const f = results(out);
  assert.equal(f.startedAt, '2026-11-29T12:00:01.000Z');
  assert.equal(f.rows[0].elapsedMs, 1000, 'one tick between starting and failing');
});

// ---- which version of the tool made these rows -------------------------------------------------------------------
test('a run records the tool version it ran with, and says so when the tree has uncommitted changes', async () => {
  const out = fresh();
  const dirty = await go({ outDir: out, deps: { toolVersion: ver(C2, true) } });
  assert.deepEqual(results(out).tool, { commit: C2, dirty: true });
  assert.ok(dirty.lines.some((l) => /uncommitted changes/.test(l) && /cannot be resumed/.test(l)), dirty.lines.join('|'));
  const clean = await go({ draw: mkDraw(1) });
  assert.ok(!clean.lines.some((l) => /uncommitted/.test(l)), 'a clean tree gets no warning');
});

test('resume across a different version of the tool is refused, and the file is left untouched', async () => {
  const out = fresh();
  await go({ outDir: out, limit: 2 });
  const before = readFileSync(join(out, 'results.json'), 'utf8');
  const rs = fakeRun();
  await assert.rejects(() => go({ outDir: out, runSample: rs, deps: { toolVersion: ver(C2) } }), /different version of the tool/);
  assert.equal(rs.calls.length, 0);
  assert.equal(readFileSync(join(out, 'results.json'), 'utf8'), before);
  const ok2 = await go({ outDir: out });
  assert.equal(ok2.rs.calls.length, 2, 'the same commit, clean on both sides, resumes');
});

test('a run on uncommitted changes cannot be resumed, and cannot resume one (the rows are not citable)', async () => {
  const dirtyOut = fresh();
  await go({ outDir: dirtyOut, limit: 1, deps: { toolVersion: ver(C1, true) } });
  await assert.rejects(() => go({ outDir: dirtyOut, deps: { toolVersion: ver(C1, true) } }), /uncommitted/);
  await assert.rejects(() => go({ outDir: dirtyOut, deps: { toolVersion: ver(C1, false) } }), /uncommitted/);
  const cleanOut = fresh();
  await go({ outDir: cleanOut, limit: 1 });
  await assert.rejects(() => go({ outDir: cleanOut, deps: { toolVersion: ver(C1, true) } }), /uncommitted/);
});

test('a results file that does not say which tool made it is refused', async () => {
  const out = fresh();
  await go({ outDir: out, limit: 1 });
  const f = results(out);
  for (const bad of [undefined, null, {}, { commit: C1 }, { commit: 'not-a-hash', dirty: false }, { commit: C1, dirty: 'no' }, { commit: 'a'.repeat(41), dirty: false }, { commit: 'a'.repeat(39), dirty: false }]) {
    writeFileSync(join(out, 'results.json'), JSON.stringify({ ...f, tool: bad }));
    const rs = fakeRun();
    await assert.rejects(() => go({ outDir: out, runSample: rs }), /tool version/, JSON.stringify(bad));
    assert.equal(rs.calls.length, 0);
  }
});

test('if the version of the tool cannot be told, nothing runs and nothing is written', async () => {
  for (const toolVersion of [() => null, () => ({ commit: null, dirty: null }), () => ({ commit: 'zzz', dirty: false }), () => ({ commit: 'a'.repeat(39), dirty: false }), () => ({ commit: 'a'.repeat(41), dirty: false }), () => ({ commit: 'A'.repeat(40), dirty: false }), () => ({ commit: C1, dirty: 'no' }), () => { throw new Error('no git'); }, async () => undefined]) {
    const out = fresh();
    const rs = fakeRun();
    await assert.rejects(() => go({ outDir: out, runSample: rs, deps: { toolVersion } }), /version of the tool/);
    assert.equal(rs.calls.length, 0);
    assert.equal(existsSync(join(out, 'results.json')), false);
  }
});

test('an unusable sandbox, with the tool version also unknown, still writes nothing', async () => {
  const out = fresh();
  await assert.rejects(() => go({ outDir: out, deps: { sandboxCheck: async () => ({ ok: false, reason: 'x' }), toolVersion: () => null } }), /sandbox|version/);
  assert.equal(existsSync(join(out, 'results.json')), false);
});

// ---- the real version lookup, with git injected -----------------------------------------------------------------
test('defaultToolVersion: the commit, and dirty when `git status --porcelain` prints anything', () => {
  const git = (table) => (args) => table[args.join(' ')] ?? { status: 1, stdout: '' };
  assert.deepEqual(defaultToolVersion({ git: git({ 'rev-parse HEAD': { status: 0, stdout: `${C1}\n` }, 'status --porcelain': { status: 0, stdout: '' } }) }), { commit: C1, dirty: false });
  assert.deepEqual(defaultToolVersion({ git: git({ 'rev-parse HEAD': { status: 0, stdout: C1 }, 'status --porcelain': { status: 0, stdout: ' M src/x.js\n' } }) }), { commit: C1, dirty: true });
  assert.deepEqual(defaultToolVersion({ git: git({ 'rev-parse HEAD': { status: 0, stdout: C1 }, 'status --porcelain': { status: 0, stdout: '?? scratch.txt\n' } }) }), { commit: C1, dirty: true }, 'an untracked file also counts: it can change what runs');
  assert.deepEqual(defaultToolVersion({ git: git({ 'rev-parse HEAD': { status: 0, stdout: C1 }, 'status --porcelain': { status: 0, stdout: 'x' } }) }), { commit: C1, dirty: true }, 'anything printed at all means dirty');
});

test('defaultToolVersion: git failing or answering nonsense is "unknown", never a guess', () => {
  const git = (table) => (args) => table[args.join(' ')] ?? { status: 1, stdout: '' };
  assert.equal(defaultToolVersion({ git: git({}) }), null);
  assert.equal(defaultToolVersion({ git: git({ 'rev-parse HEAD': { status: 0, stdout: 'not a hash' }, 'status --porcelain': { status: 0, stdout: '' } }) }), null);
  assert.equal(defaultToolVersion({ git: git({ 'rev-parse HEAD': { status: 0, stdout: C1 } }) }), null, 'a failed status check means we do not know it is clean');
  assert.equal(defaultToolVersion({ git: () => { throw new Error('no git binary'); } }), null);
  assert.equal(defaultToolVersion({ git: git({ 'rev-parse HEAD': { status: 128, stdout: C1 }, 'status --porcelain': { status: 0, stdout: '' } }) }), null, 'a failing git is unknown even if it printed something hash-shaped');
  assert.equal(defaultToolVersion({ git: git({ 'rev-parse HEAD': { status: 0, stdout: 'a'.repeat(41) }, 'status --porcelain': { status: 0, stdout: '' } }) }), null);
  assert.equal(defaultToolVersion({ git: git({ 'rev-parse HEAD': { status: 0, stdout: 'a'.repeat(39) }, 'status --porcelain': { status: 0, stdout: '' } }) }), null);
});

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url));
test('defaultToolVersion with the real git: this repository\'s HEAD, wherever the process happens to be standing', { skip: !existsSync(join(REPO_ROOT, '.git')) && 'not a git checkout' }, () => {
  const head = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: REPO_ROOT, encoding: 'utf8' }).trim();
  const here = process.cwd();
  try {
    process.chdir(tmpdir()); // a different directory, which is not a git repository
    const v = defaultToolVersion();
    assert.equal(v?.commit, head);
    assert.equal(typeof v.dirty, 'boolean');
  } finally { process.chdir(here); }
});

test('defaultToolVersion with the real git: a git that cannot run is "unknown"', () => {
  const saved = process.env.PATH;
  try {
    process.env.PATH = '/nonexistent';
    assert.equal(defaultToolVersion(), null);
  } finally { process.env.PATH = saved; }
});
