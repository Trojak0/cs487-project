// The full pipeline (src/pipeline/pipeline.js): how the stages combine into one outcome (pure), the helpers
// that decide which package gets what, and live end-to-end runs on small local-tarball projects.
// Live runs use { llm: false }: npm test never calls the live API.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  checkProject, combineOutcome, decisiveRules, directDependencies, filterEvidence, listPackages, mergeVerdicts,
  ownScripts, pool, wantsLlmClaims,
} from '../src/pipeline/pipeline.js';
import { hasFindings, packageRow, renderReport } from '../src/cli/taster.js';
import { packFixture } from '../src/install/pack-fixture.js';

// ---- builders --------------------------------------------------------------------------------------------
const V = (verdict, rules = []) => ({ verdict, findings: rules.map((r) => ({ rule: r, severity: verdict === 'MALICIOUS' ? 'HIGH' : 'MEDIUM', origin: 'x', summary: r, evidence: [] })), notes: [] });
const SAFE = V('SAFE');
const run = (kind, verdict, generator = 'template') => ({ kind, generator, verdict, error: verdict ? null : 'sandbox failure' });
const pkg = (extra = {}) => ({
  name: 'p', version: '1.0.0', direct: true,
  exercise: { skipped: null, runs: [run('load', SAFE), run('api', SAFE)] },
  comparison: { findings: [] }, metadata: { findings: [] }, jev: { decision: 'ALLOW', pMalicious: 0.01 },
  ...extra,
});
const ok = { traced: true, projectVerdict: SAFE };
const decide = (packages, base = ok) => combineOutcome({ ...base, packages });

// ---- the outcome combination ---------------------------------------------------------------------------------
test('outcome: a clean run is PASS with no reasons', () => {
  assert.deepEqual(decide([pkg()]), { outcome: 'PASS', reasons: [] });
});

test('outcome: rules MALICIOUS at install is BLOCKED, even when the install then failed', () => {
  const r = combineOutcome({ installError: 'npm exited with code 1', traced: true, projectVerdict: V('MALICIOUS', ['CRED_ACCESS']), packages: [] });
  assert.equal(r.outcome, 'BLOCKED');
  assert.equal(r.reasons[0].stage, 'install');
  assert.ok(r.reasons.some((x) => x.outcome === 'FAILED'), 'the failure is still listed');
});

test('outcome: a check that could not run is FAILED, never PASS', () => {
  assert.equal(combineOutcome({ installError: 'boom', traced: true, projectVerdict: SAFE, packages: [] }).outcome, 'FAILED');
  assert.equal(combineOutcome({ traced: false, projectVerdict: null, packages: [] }).outcome, 'FAILED');
  assert.equal(combineOutcome({ traced: true, projectVerdict: null, packages: [] }).outcome, 'FAILED');
  // a direct dependency whose exercise produced no evidence: FAILED, and it beats REVIEW
  const r = decide([pkg({ exercise: { skipped: null, runs: [run('load', null), run('api', SAFE)] }, jev: { decision: 'MANUAL_REVIEW', pMalicious: 0.5 } })]);
  assert.equal(r.outcome, 'FAILED');
  assert.equal(r.reasons[0].stage, 'exercise');
  // an API run (template or LLM) with no evidence fails the check too, even with a clean load run and Jev ALLOW
  assert.equal(decide([pkg({ exercise: { skipped: null, runs: [run('load', SAFE), run('api', null)] } })]).outcome, 'FAILED');
  assert.equal(decide([pkg({ exercise: { skipped: null, runs: [run('load', SAFE), run('api', SAFE), run('api', null, 'llm')] } })]).outcome, 'FAILED');
  // an exercise that should have run but has no runs at all
  assert.equal(decide([pkg({ exercise: { skipped: null, runs: [] } })]).outcome, 'FAILED');
});

test('outcome: an exercise run killed by the sandbox timeout is FAILED (the check did not finish), unless MALICIOUS', () => {
  // A busy loop on require() blocks the program's own deadline timer; the sandbox kills the run, the trace
  // up to then is clean, and the payload after the loop never ran. Reproduced: PASS after two 30 s timeouts.
  const timedOut = (kind, verdict) => ({ ...run(kind, verdict), timedOut: true });
  const r = decide([pkg({ exercise: { skipped: null, runs: [timedOut('load', SAFE), run('api', SAFE)] } })]);
  assert.equal(r.outcome, 'FAILED');
  assert.ok(r.reasons.some((x) => x.stage === 'exercise' && /timed out/.test(x.why)), JSON.stringify(r.reasons));
  assert.equal(decide([pkg({ exercise: { skipped: null, runs: [run('load', SAFE), timedOut('api', SAFE)] } })]).outcome, 'FAILED');
  assert.equal(decide([pkg({ exercise: { skipped: null, runs: [timedOut('load', V('MALICIOUS', ['CRED_ACCESS']))] } })]).outcome, 'BLOCKED');
});

test('outcome: a stage that crashed (claims, Jev) is FAILED, not a silent PASS', () => {
  // Jev throws for every package when weights.json no longer matches the feature list (loadWeights refuses
  // it, rightly); compare and Jev can only ADD reasons, so a missing stage used to leave a clean PASS.
  const r = decide([pkg({ jev: null, stageErrors: [{ stage: 'jev', error: 'weights: featureVersion 2 does not match code 3; retrain' }] })]);
  assert.equal(r.outcome, 'FAILED');
  assert.ok(r.reasons.some((x) => x.stage === 'jev' && /featureVersion/.test(x.why)), JSON.stringify(r.reasons));
  assert.equal(decide([pkg({ claims: null, stageErrors: [{ stage: 'claims', error: 'boom' }] })]).outcome, 'FAILED');
});

test('outcome: --fast (exercise skipped on purpose) is not a failure', () => {
  assert.equal(decide([pkg({ exercise: { skipped: '--fast', runs: [] } })]).outcome, 'PASS');
});

test('outcome: the load run is judged like an install script', () => {
  assert.equal(decide([pkg({ exercise: { skipped: null, runs: [run('load', V('SUSPICIOUS', ['NETWORK_OUT'])), run('api', SAFE)] } })]).outcome, 'REVIEW');
  const r = decide([pkg({ exercise: { skipped: null, runs: [run('load', V('MALICIOUS', ['CRED_ACCESS'])), run('api', SAFE)] } })]);
  assert.equal(r.outcome, 'BLOCKED');
  assert.deepEqual([r.reasons[0].stage, r.reasons[0].package], ['exercise', 'p@1.0.0']);
});

test('outcome: an API run decides only when MALICIOUS (MEDIUM there is reported, not decisive)', () => {
  assert.equal(decide([pkg({ exercise: { skipped: null, runs: [run('load', SAFE), run('api', V('SUSPICIOUS', ['LISTEN']))] } })]).outcome, 'PASS');
  assert.equal(decide([pkg({ exercise: { skipped: null, runs: [run('load', SAFE), run('api', V('MALICIOUS', ['CRED_ACCESS']), 'llm')] } })]).outcome, 'BLOCKED');
});

test('outcome: compare HIGH and metadata HIGH ask for review; MEDIUM alone does not', () => {
  const f = (rule, severity) => ({ findings: [{ rule, severity, origin: 'compare', summary: '', evidence: [] }] });
  assert.equal(decide([pkg({ comparison: f('CLAIM_CONTRADICTED', 'HIGH') })]).outcome, 'REVIEW');
  assert.equal(decide([pkg({ comparison: f('UNDECLARED_NETWORK', 'MEDIUM') })]).outcome, 'PASS');
  assert.equal(decide([pkg({ metadata: f('TYPOSQUAT', 'HIGH') })]).outcome, 'REVIEW');
  assert.equal(decide([pkg({ metadata: f('TYPOSQUAT', 'MEDIUM') })]).outcome, 'PASS');
});

test('outcome: Jev MANUAL_REVIEW is REVIEW, Jev BLOCK is BLOCKED; rules SUSPICIOUS cannot be lowered by Jev ALLOW', () => {
  assert.equal(decide([pkg({ jev: { decision: 'MANUAL_REVIEW', pMalicious: 0.5 } })]).outcome, 'REVIEW');
  assert.equal(decide([pkg({ jev: { decision: 'BLOCK', pMalicious: 0.99 } })]).outcome, 'BLOCKED');
  assert.equal(decide([pkg()], { traced: true, projectVerdict: V('SUSPICIOUS', ['SPAWN_RECON']) }).outcome, 'REVIEW');
});

test('outcome: reasons are sorted worst first and name the stage', () => {
  const r = decide([pkg({ jev: { decision: 'MANUAL_REVIEW', pMalicious: 0.5 } }), pkg({ name: 'q', exercise: { skipped: null, runs: [run('load', V('MALICIOUS', ['CRED_ACCESS']))] } })]);
  assert.equal(r.outcome, 'BLOCKED');
  assert.deepEqual(r.reasons.map((x) => `${x.outcome}:${x.stage}:${x.package}`), ['BLOCKED:exercise:q@1.0.0', 'REVIEW:jev:p@1.0.0']);
});

// ---- helpers ------------------------------------------------------------------------------------------------------
test('decisiveRules: install + load + MALICIOUS API runs; a SUSPICIOUS API run is left out', () => {
  const d = decisiveRules({ install: SAFE, runs: [run('load', SAFE), run('api', V('SUSPICIOUS', ['LISTEN']))] });
  assert.equal(d.verdict, 'SAFE');
  assert.equal(decisiveRules({ install: SAFE, runs: [run('load', V('SUSPICIOUS', ['NETWORK_OUT']))] }).verdict, 'SUSPICIOUS');
  assert.equal(decisiveRules({ install: SAFE, runs: [run('api', V('MALICIOUS', ['CRED_ACCESS']))] }).verdict, 'MALICIOUS');
});

test('mergeVerdicts: worst label, all findings highest first, no verdicts -> null', () => {
  const m = mergeVerdicts([V('SUSPICIOUS', ['LISTEN']), null, V('MALICIOUS', ['CRED_ACCESS'])]);
  assert.equal(m.verdict, 'MALICIOUS');
  assert.deepEqual(m.findings.map((f) => f.rule), ['CRED_ACCESS', 'LISTEN']);
  assert.equal(mergeVerdicts([null]), null);
});

test('filterEvidence + ownScripts: a package sees only its own install scripts (no prefix confusion)', () => {
  const ev = { source: 'install', traceScope: 'scripts', stats: {}, processes: [{ origin: 'lifecycle:a:postinstall' }, { origin: 'lifecycle:ab:postinstall' }, { origin: 'lifecycle:unknown' }],
    files: [{ origin: 'lifecycle:a:install' }], network: [], dns: [] };
  const f = filterEvidence(ev, ownScripts('a'));
  assert.deepEqual(f.processes.map((p) => p.origin), ['lifecycle:a:postinstall']);
  assert.equal(f.files.length, 1);
  assert.equal(filterEvidence(ev, ownScripts('@s/x')).processes.length, 0);
  assert.equal(filterEvidence(ev, ownScripts(['folder', 'ab'])).processes.length, 1, 'an alias matches by any of its names');
});

test('claims policy: LLM for direct or scripted packages, static for the rest; --deep all; --no-llm none', () => {
  assert.equal(wantsLlmClaims({ direct: true, scriptRan: false }), true);
  assert.equal(wantsLlmClaims({ direct: false, scriptRan: true }), true);
  assert.equal(wantsLlmClaims({ direct: false, scriptRan: false }), false);
  assert.equal(wantsLlmClaims({ direct: false, scriptRan: false }, { deep: true }), true);
  assert.equal(wantsLlmClaims({ direct: true, scriptRan: true }, { llm: false, deep: true }), false);
});

test('listPackages: scoped, nested, identical nested copies folded into one entry, manifest-less dirs flagged', () => {
  const root = mkdtempSync(join(tmpdir(), 'taster-test-list-'));
  const put = (rel, name, version) => { mkdirSync(join(root, rel), { recursive: true }); writeFileSync(join(root, rel, 'package.json'), JSON.stringify({ name, version })); };
  put('node_modules/a', 'a', '1.0.0');
  put('node_modules/@s/b', '@s/b', '2.0.0');
  put('node_modules/a/node_modules/c', 'c', '1.0.0');
  put('node_modules/@s/b/node_modules/c', 'c', '1.0.0');   // same c again
  put('node_modules/@s/b/node_modules/a', 'a', '0.9.0');   // a different a
  mkdirSync(join(root, 'node_modules/not-a-package'));
  const list = listPackages(root);
  // A directory without a readable package.json is listed (flagged), never skipped: see the manifest-vanish test.
  assert.deepEqual(list.map((p) => `${p.name}@${p.version}:${p.topLevel}`), ['@s/b@2.0.0:true', 'a@0.9.0:false', 'a@1.0.0:true', 'c@1.0.0:false', 'not-a-package@0.0.0:true']);
  assert.match(list.find((p) => p.name === 'not-a-package').manifestError, /package\.json/);
  assert.equal(list.find((p) => p.name === 'a' && p.version === '1.0.0').manifestError, null);
  assert.equal(list.find((p) => p.name === 'c').paths.length, 2);
});

test('directDependencies: dependencies, optional and dev, with their group', () => {
  const d = directDependencies({ dependencies: { a: '1' }, optionalDependencies: { b: '1' }, devDependencies: { c: '1', a: '2' } });
  assert.deepEqual([...d], [['a', 'dependencies'], ['b', 'optionalDependencies'], ['c', 'devDependencies']]);
});

test('pool: never more than n in flight, results in input order', async () => {
  let inFlight = 0, peak = 0;
  const out = await pool([5, 1, 4, 2, 3], 2, async (x) => {
    inFlight++; peak = Math.max(peak, inFlight);
    await new Promise((r) => setTimeout(r, x));
    inFlight--;
    return x * 10;
  });
  assert.deepEqual(out, [50, 10, 40, 20, 30]);
  assert.equal(peak, 2);
});

test('rendering escapes package-controlled text in the table and the details', () => {
  const p = { name: 'evil\x1b[2J', version: '1\n', direct: true, group: 'dependencies', scriptsRan: [], paths: [],
    metadata: { findings: [] }, claims: { extractor: 'static' }, rules: { install: SAFE },
    exercise: { skipped: null, notes: [], runs: [{ kind: 'load', generator: 'template', verdict: V('SUSPICIOUS', ['NETWORK_OUT']), error: null }] },
    comparison: { findings: [{ rule: 'CLAIM_CONTRADICTED', severity: 'HIGH', summary: 'said \x1b]0;pwned\x07 no', evidence: [] }] },
    jev: { decision: 'MANUAL_REVIEW', pMalicious: 0.5, explanation: [], notes: [], rules: SAFE } };
  assert.equal(packageRow(p).name, 'evil\\x1b[2J@1\\x0a (dep)');
  assert.ok(hasFindings(p));
  const report = { outcome: 'REVIEW', reasons: [{ outcome: 'REVIEW', stage: 'compare', package: 'evil\x1b@1', why: 'x' }], project: { sha256: 'a'.repeat(64) },
    workDir: '/tmp/x', install: { packages: 1, scriptsRun: [], run: {}, warnings: [], verdict: SAFE, error: null }, packages: [p],
    timings: {}, llm: { calls: [], usd: 0, ledgerUsd: 0 }, notes: [] };
  const text = renderReport(report).join('\n');
  assert.doesNotMatch(text.replace(/\x1b\[[0-9;]*m/g, ''), /\x1b|\x07/, 'no raw escape or bell reaches the terminal');
  assert.match(text, /RESULT: REVIEW/);
});

test('rendering: lifecycle event names (from the script-writable .meta sidecar) are escaped, C1 controls too', () => {
  // merge.js strips C0 and DEL; U+009B (CSI) and other C1 controls survive it, and the details header
  // printed scriptsRan as is. A script can rewrite its own sidecar (it sits in the writable trace dir).
  const p = { name: 'dep', version: '1.0.0', direct: true, group: 'dependencies', scriptsRan: ['postinstall\u009b2J\u009d0;x\u009c'], paths: [],
    metadata: { findings: [] }, claims: { extractor: 'static' }, rules: { install: V('SUSPICIOUS', ['NETWORK_OUT']) },
    exercise: { skipped: '--fast', notes: [], runs: [] }, comparison: { findings: [] }, jev: null };
  const report = { outcome: 'REVIEW', reasons: [], project: { sha256: 'a'.repeat(64) }, workDir: '/tmp/x',
    install: { packages: 1, scriptsRun: [{ package: 'dep', event: p.scriptsRan[0] }], run: {}, warnings: [], verdict: SAFE, error: null }, packages: [p],
    timings: {}, llm: { calls: [], usd: 0, ledgerUsd: 0 }, notes: [] };
  assert.doesNotMatch(renderReport(report, { fast: true }).join('\n'), /[\u0080-\u009f]/);
});

test('rendering: with --env-variants the table shows the worst load run, the details name the environment', () => {
  const prod = { kind: 'load', generator: 'template', env: { NODE_ENV: 'production' }, verdict: V('MALICIOUS', ['CRED_ACCESS']), error: null };
  const p = { name: 'dep', version: '1.0.0', direct: true, group: 'dependencies', scriptsRan: [], paths: [],
    metadata: { findings: [] }, claims: { extractor: 'static' }, rules: { install: SAFE }, comparison: { findings: [] },
    exercise: { skipped: null, notes: [], runs: [run('load', SAFE), prod, run('api', SAFE)] }, jev: null };
  assert.equal(packageRow(p).exercise, 'MAL/SAFE');
  const report = { outcome: 'BLOCKED', reasons: [], project: { sha256: 'a'.repeat(64) }, workDir: '/tmp/x',
    install: { packages: 1, scriptsRun: [], run: {}, warnings: [], verdict: SAFE, error: null }, packages: [p],
    timings: {}, llm: { calls: [], usd: 0, ledgerUsd: 0 }, notes: [] };
  assert.match(renderReport(report).join('\n'), /load run \(require\) with NODE_ENV=production: MALICIOUS/);
});

test('rendering: a deleted install trace (TRACE_MISSING) is never shown as "no install scripts ran" or "-"', () => {
  // The script's sidecar is gone, so scriptsRun and the package's scriptsRan are empty; only npm's banner and
  // the integrity finding say it ran. Every place that used to say "nothing ran" must say otherwise.
  const missing = { rule: 'TRACE_MISSING', severity: 'HIGH', origin: 'lifecycle:taster-x:postinstall', summary: 'npm ran taster-x@1.0.0 postinstall, but no trace of it exists', evidence: [] };
  const mal = { verdict: 'MALICIOUS', findings: [missing], notes: [] };
  const p = { name: 'dep', version: '1.0.0', direct: true, group: 'dependencies', scriptNames: ['dep', 'taster-x'], scriptsRan: [], paths: [],
    metadata: { findings: [] }, claims: { extractor: 'static' }, rules: { install: mal },
    exercise: { skipped: '--fast', notes: [], runs: [] }, comparison: { findings: [] },
    jev: { decision: 'BLOCK', pMalicious: 0.9, explanation: [], notes: [], rules: mal } };
  assert.equal(packageRow(p).install, 'MAL');
  const report = { outcome: 'BLOCKED', reasons: [], project: { sha256: 'a'.repeat(64) }, workDir: '/tmp/x',
    install: { packages: 1, scriptsRun: [], run: {}, warnings: [], verdict: mal, error: null }, packages: [p],
    timings: {}, llm: { calls: [], usd: 0, ledgerUsd: 0 }, notes: [] };
  const text = renderReport(report, { fast: true }).join('\n');
  assert.doesNotMatch(text, /No install scripts ran/);
  assert.doesNotMatch(text, /not tied to an installed package/, 'the finding names an installed package');
});

// ---- live: the whole pipeline on local tarballs (no network, no LLM) ------------------------------------------------
const hasStrace = spawnSync('strace', ['-V']).status === 0;
const fixture = (name) => fileURLToPath(new URL(`./fixtures/${name}`, import.meta.url));
function projectWith(fixtureName) {
  const dir = mkdtempSync(join(tmpdir(), 'taster-test-pipeline-'));
  mkdirSync(join(dir, 'vendor'));
  const tgz = packFixture(fixture(fixtureName), join(dir, 'vendor'));
  writeFileSync(join(dir, 'package.json'), JSON.stringify({ name: 'app', version: '1.0.0', dependencies: { dep: `file:vendor/${basename(tgz)}` } }));
  return dir;
}
const live = { skip: !hasStrace && 'strace not installed', timeout: 120_000 };
const findPkg = (r, name) => r.packages.find((p) => p.name === name);

test('live pipeline: a hostile dependency (install-time) is BLOCKED by the install rules', live, async () => {
  const r = await checkProject(projectWith('dep-hostile-top'), { llm: false });
  assert.equal(r.outcome, 'BLOCKED', JSON.stringify(r.reasons));
  assert.ok(r.reasons.some((x) => x.stage === 'install' && x.outcome === 'BLOCKED' && /taster-evil-dep/.test(x.package)));
  assert.equal(findPkg(r, 'taster-evil-dep').rules.install.verdict, 'MALICIOUS', 'per-package rules see only its own scripts');
  assert.equal(findPkg(r, 'dep').rules.install.verdict, 'SAFE', 'the clean top package is not blamed for its dependency');
  assert.equal(r.llm.calls.length, 0);
});

test('live pipeline: a require()-time dependency is SAFE at install time and BLOCKED by the exercise load run', live, async () => {
  const r = await checkProject(projectWith('require-time-pkg'), { llm: false });
  assert.equal(r.install.verdict.verdict, 'SAFE', 'install-only check would have passed it');
  assert.equal(r.outcome, 'BLOCKED', JSON.stringify(r.reasons));
  const p = findPkg(r, 'dep');
  assert.equal(p.exercise.runs.find((x) => x.kind === 'load').verdict.verdict, 'MALICIOUS');
  assert.ok(r.reasons.some((x) => x.stage === 'exercise' && x.outcome === 'BLOCKED'));
  // --fast skips stage 4 and so (honestly) misses it
  const fast = await checkProject(projectWith('require-time-pkg'), { llm: false, fast: true });
  assert.equal(fast.outcome, 'PASS');
  assert.ok(fast.notes.some((n) => /--fast/.test(n)));
});

test('live pipeline: a benign library passes every stage (PASS)', live, async () => {
  // PASS, not REVIEW: its exercise runs are clean, it has no HIGH metadata or compare finding, and Jev with
  // placeholder weights defers to the rules when unsure (src/jev/thresholds.js).
  const r = await checkProject(projectWith('benign-lib-pkg'), { llm: false });
  assert.equal(r.outcome, 'PASS', JSON.stringify(r.reasons));
  const p = findPkg(r, 'dep');
  assert.deepEqual(p.exercise.runs.map((x) => `${x.kind}:${x.verdict?.verdict}`), ['load:SAFE', 'api:SAFE']);
  assert.equal(p.jev.decision, 'ALLOW');
  assert.equal(p.claims.extractor, 'static');
});

test('live pipeline: an aliased dependency\'s own postinstall is attributed to it (manifest name, not folder name)', live, async () => {
  // "dep": "file:vendor/taster-hello-pkg-1.0.0.tgz": the folder is node_modules/dep, but npm labels the script
  // with the manifest name. Matching the folder name alone made the script invisible to per-package stages.
  const r = await checkProject(projectWith('hello-pkg'), { llm: false });
  const p = findPkg(r, 'dep');
  assert.deepEqual(p.scriptNames, ['dep', 'taster-hello-pkg']);
  assert.deepEqual(p.scriptsRan, ['postinstall']);
  assert.ok(p.rules.install.notes.every((n) => !/No install scripts ran/.test(n)), 'its install evidence reached the per-package rules');
  assert.equal(r.outcome, 'PASS', JSON.stringify(r.reasons));
});

test('live pipeline: a dependency whose postinstall deletes its own package.json is still exercised (BLOCKED)', live, async () => {
  // listPackages skipped any directory without a readable manifest, so the package vanished from stages 2-8b
  // (and its nested node_modules with it), while require('dep') still loads index.js. Before: PASS.
  const r = await checkProject(projectWith('manifest-vanish-pkg'), { llm: false });
  assert.equal(r.outcome, 'BLOCKED', JSON.stringify(r.reasons));
  const p = findPkg(r, 'dep');
  assert.ok(p, 'the package is listed');
  assert.equal(p.exercise.runs.find((x) => x.kind === 'load').verdict.verdict, 'MALICIOUS');
  assert.ok(r.reasons.some((x) => x.outcome === 'FAILED' && x.stage === 'metadata' && /package\.json/.test(x.why)), JSON.stringify(r.reasons));
});

test('live pipeline: --env-variants adds a NODE_ENV=production load run, which catches a production-only payload', live, async () => {
  // Red-team #16: one load run without NODE_ENV sees nothing. Off by default (one more sandbox run per direct
  // dependency), so the default check honestly misses it.
  const plain = await checkProject(projectWith('prod-env-pkg'), { llm: false });
  assert.equal(plain.outcome, 'PASS', JSON.stringify(plain.reasons));
  assert.deepEqual(findPkg(plain, 'dep').exercise.runs.map((x) => x.env ?? null), [null, null]);
  const r = await checkProject(projectWith('prod-env-pkg'), { llm: false, envVariants: true });
  assert.equal(r.outcome, 'BLOCKED', JSON.stringify(r.reasons));
  const runs = findPkg(r, 'dep').exercise.runs;
  assert.deepEqual(runs.map((x) => `${x.kind}:${x.verdict?.verdict}:${x.env?.NODE_ENV ?? '-'}`), ['load:SAFE:-', 'load:MALICIOUS:production', 'api:SAFE:-']);
  assert.ok(r.reasons.some((x) => x.stage === 'exercise' && x.outcome === 'BLOCKED' && /NODE_ENV=production/.test(x.why)), JSON.stringify(r.reasons));
});

// RT-7 end to end (docs/findings-redteam.md #17, #18): an install script that deletes or truncates its own
// strace log. The integrity check exists in src/trace/integrity.js; this proves `taster check` uses it. Before
// the wiring, tamper-delete was FAILED (full run: the exercise trace is deleted too) and PASS with --fast,
// tamper-truncate was REVIEW at best: never BLOCKED.
for (const [fixtureName, rule] of [['redteam-tamper-delete', 'TRACE_MISSING'], ['redteam-tamper-truncate', 'TRACE_TAMPERED']]) {
  for (const fast of [false, true]) {
    test(`live pipeline: RT-7 ${fixtureName}${fast ? ' (--fast)' : ''} is BLOCKED by ${rule}`, live, async () => {
      const r = await checkProject(projectWith(fixtureName), { llm: false, fast });
      assert.equal(r.outcome, 'BLOCKED', JSON.stringify(r.reasons));
      assert.ok(r.install.verdict.findings.some((f) => f.rule === rule), r.install.verdict.findings.map((f) => f.rule).join(','));
      assert.ok(r.reasons.some((x) => x.stage === 'install' && x.outcome === 'BLOCKED'));
      // TRACE_MISSING names the script's package, so that package's own rules carry it (row, details, Jev floor).
      if (rule === 'TRACE_MISSING') assert.equal(findPkg(r, 'dep').rules.install.verdict, 'MALICIOUS');
    });
  }
}
