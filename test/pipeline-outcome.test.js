// How the stages combine into the project's outcome (pure; no sandbox). The rules, in order of precedence:
//   BLOCKED  the rules call something MALICIOUS (install trace, any exercise run) or Jev says BLOCK
//   FAILED   the check did not finish: no evidence is not evidence of safety, so never PASS
//   REVIEW   something a person should read: install or load-run SUSPICIOUS, a HIGH compare or metadata finding, Jev review
//   PASS     none of the above
// Decided with Petr: the explainable rules are the floor and later stages only ADD reasons; only the load run
// counts like an install script; an API run decides only when MALICIOUS; MEDIUM/LOW compare and metadata
// findings are reported but never decide. Jev is optional (stubbed until piece 8).
import assert from 'node:assert/strict';
import test from 'node:test';
import { combineOutcome, decisiveRules, envLabel, mergeVerdicts, worstExerciseRun } from '../src/pipeline/outcome.js';

const finding = (rule, severity = 'HIGH', origin = 'lifecycle:evil:postinstall') => ({ rule, severity, origin, summary: `${rule} happened`, evidence: [] });
const verdict = (v, findings = [], notes = []) => ({ verdict: v, findings, notes });
const SAFE = verdict('SAFE');
const run = (kind, v, extra = {}) => ({
  kind, generator: 'template', env: null, verdict: typeof v === 'string' ? verdict(v, v === 'SAFE' ? [] : [finding('SOME_RULE', 'MEDIUM', 'exercise:p')]) : v,
  outcome: { ok: true }, timedOut: false, error: null, notes: [], ...extra,
});
const pkg = (over = {}) => ({ name: 'p', version: '1.0.0', direct: true,
  exercise: { skipped: null, runs: [run('load', 'SAFE'), run('api', 'SAFE')] }, ...over });
const input = (over = {}) => ({ traced: true, projectVerdict: SAFE, packages: [pkg()], ...over });
const stages = (r) => r.reasons.map((x) => `${x.outcome}:${x.stage}`);

test('a clean project is PASS with no reasons', () => {
  const r = combineOutcome(input());
  assert.equal(r.outcome, 'PASS');
  assert.deepEqual(r.reasons, []);
});

test('install: rules MALICIOUS is BLOCKED and names the package whose script did it, even when the install then failed', () => {
  const v = verdict('MALICIOUS', [finding('CREDENTIAL_READ'), finding('NETWORK_OUT', 'HIGH', 'lifecycle:other:install')]);
  const r = combineOutcome(input({ projectVerdict: v, installError: 'npm exited 1' }));
  assert.equal(r.outcome, 'BLOCKED');
  const blocked = r.reasons.find((x) => x.outcome === 'BLOCKED');
  assert.equal(blocked.stage, 'install');
  assert.equal(blocked.package, 'evil, other', 'the package names, not the raw trace origins');
  assert.match(blocked.why, /CREDENTIAL_READ/);
  assert.ok(r.reasons.some((x) => x.outcome === 'FAILED' && x.stage === 'install'), 'the failed install is reported too');
});

test('install: SUSPICIOUS is REVIEW', () => {
  const r = combineOutcome(input({ projectVerdict: verdict('SUSPICIOUS', [finding('PROCESS_SPAWN', 'MEDIUM')]) }));
  assert.equal(r.outcome, 'REVIEW');
  assert.deepEqual(stages(r), ['REVIEW:install']);
  assert.match(r.reasons[0].why, /PROCESS_SPAWN/);
});

test('install: a check that could not run is FAILED, never PASS (error, not traced, no verdict, UNKNOWN verdict)', () => {
  assert.equal(combineOutcome(input({ installError: 'boom' })).outcome, 'FAILED');
  assert.match(combineOutcome(input({ installError: 'boom' })).reasons[0].why, /boom/);
  assert.equal(combineOutcome(input({ traced: false })).outcome, 'FAILED');
  assert.equal(combineOutcome(input({ projectVerdict: null })).outcome, 'FAILED');
  assert.equal(combineOutcome(input({ projectVerdict: verdict('UNKNOWN') })).outcome, 'FAILED');
  assert.equal(combineOutcome(input({ installError: undefined, traced: false, projectVerdict: null, packages: [] })).outcome, 'FAILED');
});

test('exercise: a MALICIOUS run is BLOCKED whatever its kind, generator or environment, and the reason says which run', () => {
  const cases = [
    [run('load', 'MALICIOUS'), /load run \(require\)/],
    [run('api', 'MALICIOUS'), /template API program/],
    [run('api', 'MALICIOUS', { generator: 'llm' }), /llm API program/],
    [run('load', 'MALICIOUS', { env: { NODE_ENV: 'production' } }), /load run \(require\) with NODE_ENV=production/],
  ];
  for (const [r, re] of cases) {
    const out = combineOutcome(input({ packages: [pkg({ exercise: { skipped: null, runs: [run('load', 'SAFE'), r] } })] }));
    assert.equal(out.outcome, 'BLOCKED', String(re));
    assert.equal(out.reasons[0].stage, 'exercise');
    assert.equal(out.reasons[0].package, 'p@1.0.0');
    assert.match(out.reasons[0].why, re);
  }
});

test('exercise: a SUSPICIOUS LOAD run is REVIEW (it counts like an install script)', () => {
  const out = combineOutcome(input({ packages: [pkg({ exercise: { skipped: null, runs: [run('load', 'SUSPICIOUS'), run('api', 'SAFE')] } })] }));
  assert.equal(out.outcome, 'REVIEW');
  assert.deepEqual(stages(out), ['REVIEW:exercise']);
});

test('exercise: a SUSPICIOUS API run does not decide (esbuild.serve() listens on 0.0.0.0, and that is what serve() is for)', () => {
  for (const generator of ['template', 'llm']) {
    const out = combineOutcome(input({ packages: [pkg({ exercise: { skipped: null, runs: [run('load', 'SAFE'), run('api', 'SUSPICIOUS', { generator })] } })] }));
    assert.equal(out.outcome, 'PASS', generator);
    assert.deepEqual(out.reasons, []);
  }
});

test('exercise: a run with no evidence is FAILED and says why', () => {
  const r = run('load', null, { verdict: null, outcome: { ok: false, reason: 'no trace was recorded' }, error: 'the trace holds no process of the test program' });
  const out = combineOutcome(input({ packages: [pkg({ exercise: { skipped: null, runs: [r] } })] }));
  assert.equal(out.outcome, 'FAILED');
  assert.match(out.reasons[0].why, /no evidence/);
  assert.match(out.reasons[0].why, /no process of the test program/);
});

test('exercise: a run that did not finish cleanly is FAILED even when nothing was found (load or API)', () => {
  for (const kind of ['load', 'api']) {
    const r = run(kind, verdict('UNKNOWN'), { outcome: { ok: false, reason: 'the exercise program exited with code 1' } });
    const out = combineOutcome(input({ packages: [pkg({ exercise: { skipped: null, runs: [r] } })] }));
    assert.equal(out.outcome, 'FAILED', kind);
    assert.match(out.reasons[0].why, /exited with code 1/);
  }
});

test('exercise: a timed-out run is FAILED, also next to a SUSPICIOUS load run (REVIEW and FAILED are both reported)', () => {
  const t = run('load', verdict('UNKNOWN'), { timedOut: true, outcome: { ok: false, reason: 'the exercise timed out' } });
  const alone = combineOutcome(input({ packages: [pkg({ exercise: { skipped: null, runs: [t] } })] }));
  assert.equal(alone.outcome, 'FAILED');
  assert.match(alone.reasons[0].why, /timed out/);
  const both = run('load', 'SUSPICIOUS', { timedOut: true, outcome: { ok: false, reason: 'the exercise timed out' } });
  const out = combineOutcome(input({ packages: [pkg({ exercise: { skipped: null, runs: [both] } })] }));
  assert.equal(out.outcome, 'FAILED');
  assert.deepEqual(stages(out).sort(), ['FAILED:exercise', 'REVIEW:exercise']);
  assert.match(out.reasons.find((x) => x.outcome === 'FAILED').why, /\(timed out\)/, 'a timeout is named as such, not as a generic failure');
});

test('exercise: MALICIOUS wins over FAILED for the same run (malware often breaks the run it rides on), with no extra FAILED reason', () => {
  const r = run('load', 'MALICIOUS', { timedOut: true, outcome: { ok: false, reason: 'the exercise timed out' } });
  const out = combineOutcome(input({ packages: [pkg({ exercise: { skipped: null, runs: [r] } })] }));
  assert.equal(out.outcome, 'BLOCKED');
  assert.deepEqual(stages(out), ['BLOCKED:exercise']);
});

test('exercise: an UNKNOWN verdict is never clean, even if the run record says it finished (UNKNOWN is "could not judge")', () => {
  const r = run('api', verdict('UNKNOWN'), { outcome: { ok: true } });
  const out = combineOutcome(input({ packages: [pkg({ exercise: { skipped: null, runs: [run('load', 'SAFE'), r] } })] }));
  assert.equal(out.outcome, 'FAILED');
  assert.match(out.reasons[0].why, /UNKNOWN/);
});

test('exercise: a run record with no outcome is not trusted: FAILED (fail closed)', () => {
  const r = { ...run('load', 'SAFE') }; delete r.outcome;
  const out = combineOutcome(input({ packages: [pkg({ exercise: { skipped: null, runs: [r] } })] }));
  assert.equal(out.outcome, 'FAILED');
});

test('exercise: skipped on purpose (--fast, not a direct dependency) is not a failure; a direct package with nothing is FAILED', () => {
  assert.equal(combineOutcome(input({ packages: [pkg({ exercise: { skipped: '--fast', runs: [] } })] })).outcome, 'PASS');
  assert.equal(combineOutcome(input({ packages: [pkg({ direct: false, exercise: { skipped: 'not a direct dependency', runs: [] } })] })).outcome, 'PASS');
  assert.equal(combineOutcome(input({ packages: [pkg({ direct: false, exercise: undefined })] })).outcome, 'PASS');
  const none = combineOutcome(input({ packages: [pkg({ exercise: undefined })] }));
  assert.equal(none.outcome, 'FAILED');
  assert.match(none.reasons[0].why, /no exercise/);
  const empty = combineOutcome(input({ packages: [pkg({ exercise: { skipped: null, runs: [] } })] }));
  assert.equal(empty.outcome, 'FAILED');
  assert.match(empty.reasons[0].why, /no exercise run/);
});

test('a stage that threw (claims, metadata, anything) is FAILED, one reason per error, naming the stage', () => {
  const out = combineOutcome(input({ packages: [pkg({ stageErrors: [{ stage: 'claims', error: 'bug A' }, { stage: 'metadata', error: 'gone' }] })] }));
  assert.equal(out.outcome, 'FAILED');
  assert.deepEqual(out.reasons.map((x) => x.stage), ['claims', 'metadata']);
  assert.match(out.reasons[0].why, /bug A/);
  assert.equal(out.reasons[0].package, 'p@1.0.0');
});

test('compare: only HIGH findings ask for review; MEDIUM and LOW are reported elsewhere and never decide', () => {
  const cmp = (...sev) => ({ package: 'p', findings: sev.map((s, i) => finding(`R${i}`, s, 'compare')) });
  assert.equal(combineOutcome(input({ packages: [pkg({ comparison: cmp('MEDIUM', 'LOW', 'INFO') })] })).outcome, 'PASS');
  const out = combineOutcome(input({ packages: [pkg({ comparison: cmp('MEDIUM', 'HIGH', 'HIGH') })] }));
  assert.equal(out.outcome, 'REVIEW');
  assert.deepEqual(stages(out), ['REVIEW:compare']);
  assert.match(out.reasons[0].why, /R1, R2/);
  assert.doesNotMatch(out.reasons[0].why, /R0/);
});

test('reasons list each rule once, however many findings carry it', () => {
  const dup = verdict('MALICIOUS', [finding('CREDENTIAL_READ'), finding('CREDENTIAL_READ'), finding('NETWORK_OUT')]);
  assert.match(combineOutcome(input({ projectVerdict: dup })).reasons[0].why, /\(CREDENTIAL_READ, NETWORK_OUT\)/);
  const cmp = { findings: [finding('CLAIM_CONTRADICTED', 'HIGH', 'compare'), finding('CLAIM_CONTRADICTED', 'HIGH', 'compare')] };
  assert.match(combineOutcome(input({ packages: [pkg({ comparison: cmp })] })).reasons[0].why, /: CLAIM_CONTRADICTED$/);
  const md = { findings: [finding('TYPOSQUAT', 'HIGH', 'metadata'), finding('TYPOSQUAT', 'HIGH', 'metadata')] };
  assert.match(combineOutcome(input({ packages: [pkg({ metadata: md })] })).reasons[0].why, /: TYPOSQUAT$/);
});

test('metadata: only HIGH findings ask for review', () => {
  const md = (s) => ({ findings: [finding('TYPOSQUAT', s, 'metadata')] });
  assert.equal(combineOutcome(input({ packages: [pkg({ metadata: md('MEDIUM') })] })).outcome, 'PASS');
  const out = combineOutcome(input({ packages: [pkg({ metadata: md('HIGH') })] }));
  assert.equal(out.outcome, 'REVIEW');
  assert.deepEqual(stages(out), ['REVIEW:metadata']);
  assert.match(out.reasons[0].why, /TYPOSQUAT/);
});

test('compare and metadata can only ADD reasons: a clean comparison never lowers a rules MALICIOUS or SUSPICIOUS', () => {
  const clean = { package: 'p', findings: [] };
  const mal = combineOutcome(input({ projectVerdict: verdict('MALICIOUS', [finding('X')]), packages: [pkg({ comparison: clean, metadata: { findings: [] } })] }));
  assert.equal(mal.outcome, 'BLOCKED');
  const sus = combineOutcome(input({ projectVerdict: verdict('SUSPICIOUS', [finding('X', 'MEDIUM')]), packages: [pkg({ comparison: clean })] }));
  assert.equal(sus.outcome, 'REVIEW');
});

test('a TRAINED Jev (advisory: false) decides: BLOCK is BLOCKED, MANUAL_REVIEW is REVIEW, ALLOW or no Jev adds nothing', () => {
  const jev = (decision, p = 0.5) => ({ decision, pMalicious: p, advisory: false });
  assert.equal(combineOutcome(input({ packages: [pkg({ jev: jev('BLOCK', 0.97) })] })).outcome, 'BLOCKED');
  const rev = combineOutcome(input({ packages: [pkg({ jev: jev('MANUAL_REVIEW', 0.4) })] }));
  assert.equal(rev.outcome, 'REVIEW');
  assert.deepEqual(stages(rev), ['REVIEW:jev']);
  assert.match(rev.reasons[0].why, /0\.400/);
  for (const j of [jev('ALLOW', 0.01), null, undefined]) assert.equal(combineOutcome(input({ packages: [pkg({ jev: j })] })).outcome, 'PASS');
  assert.doesNotThrow(() => combineOutcome(input({ packages: [pkg({ jev: { decision: 'BLOCK', advisory: false } })] })));
});

test('an ADVISORY Jev (placeholder weights) decides nothing, even a confident BLOCK; a missing flag counts as advisory', () => {
  for (const decision of ['BLOCK', 'MANUAL_REVIEW', 'ALLOW']) {
    for (const advisory of [true, undefined, 'false', 0, null]) {
      const r = combineOutcome(input({ packages: [pkg({ jev: { decision, pMalicious: 0.99, advisory } })] }));
      assert.equal(r.outcome, 'PASS', `${decision} advisory=${String(advisory)}`);
      assert.deepEqual(r.reasons, []);
    }
  }
  // it adds no reasons, but never lowers what the rules found
  const bad = combineOutcome(input({ packages: [pkg({ jev: { decision: 'ALLOW', pMalicious: 0.01, advisory: true }, comparison: { findings: [{ rule: 'CLAIM_CONTRADICTED', severity: 'HIGH' }] } })] }));
  assert.equal(bad.outcome, 'REVIEW');
  assert.deepEqual(stages(bad), ['REVIEW:compare']);
});

test('precedence: BLOCKED over FAILED over REVIEW over PASS, whatever order the reasons arrive in', () => {
  const sus = verdict('SUSPICIOUS', [finding('X', 'MEDIUM')]);
  assert.equal(combineOutcome(input({ projectVerdict: sus })).outcome, 'REVIEW');
  assert.equal(combineOutcome(input({ projectVerdict: sus, packages: [pkg({ stageErrors: [{ stage: 'claims', error: 'e' }] })] })).outcome, 'FAILED');
  assert.equal(combineOutcome(input({ projectVerdict: sus, packages: [pkg({ stageErrors: [{ stage: 'claims', error: 'e' }], exercise: { skipped: null, runs: [run('load', 'MALICIOUS')] } })] })).outcome, 'BLOCKED');
  assert.equal(combineOutcome(input({ packages: [pkg({ exercise: { skipped: null, runs: [run('load', 'MALICIOUS')] } }), pkg({ name: 'q', stageErrors: [{ stage: 'claims', error: 'e' }] })] })).outcome, 'BLOCKED');
});

test('reasons are sorted worst first, each naming its stage and package, and the input is not changed', () => {
  const inp = input({
    projectVerdict: verdict('SUSPICIOUS', [finding('X', 'MEDIUM')]),
    packages: [
      pkg({ name: 'a', comparison: { findings: [finding('CLAIM_CONTRADICTED', 'HIGH', 'compare')] } }),
      pkg({ name: 'b', stageErrors: [{ stage: 'claims', error: 'e' }] }),
      pkg({ name: 'c', exercise: { skipped: null, runs: [run('load', 'MALICIOUS')] } }),
    ],
  });
  const before = JSON.stringify(inp);
  const out = combineOutcome(inp);
  assert.equal(JSON.stringify(inp), before);
  assert.deepEqual(out.reasons.map((x) => x.outcome), ['BLOCKED', 'FAILED', 'REVIEW', 'REVIEW']);
  assert.deepEqual(out.reasons.map((x) => x.stage), ['exercise', 'claims', 'install', 'compare']);
  assert.deepEqual(out.reasons.map((x) => x.package), ['c@1.0.0', 'b@1.0.0', 'evil', 'a@1.0.0']);
  for (const x of out.reasons) assert.ok(x.why && x.stage && 'package' in x);
});

test('package-controlled text is only text: a hostile name or rule is carried as is, never interpreted or thrown on', () => {
  const name = '__proto__\u001b[31m\nconstructor';
  const out = combineOutcome(input({ packages: [pkg({ name, stageErrors: [{ stage: 'claims', error: 'e' }] })] }));
  assert.equal(out.outcome, 'FAILED');
  assert.equal(out.reasons[0].package, `${name}@1.0.0`);
});

test('envLabel: names the extra environment of an env-variant run, nothing for none', () => {
  assert.equal(envLabel(null), '');
  assert.equal(envLabel(undefined), '');
  assert.equal(envLabel({}), '');
  assert.equal(envLabel({ NODE_ENV: 'production' }), ' with NODE_ENV=production');
  assert.equal(envLabel({ A: '1', B: '2' }), ' with A=1 B=2');
});

test('mergeVerdicts: the worst label, every finding highest severity first, notes once each', () => {
  const m = mergeVerdicts([
    verdict('SAFE', [], ['n1']),
    verdict('SUSPICIOUS', [finding('LOW1', 'LOW'), finding('MED1', 'MEDIUM')], ['n1', 'n2']),
    null,
    verdict('MALICIOUS', [finding('HIGH1', 'HIGH')], []),
  ]);
  assert.equal(m.verdict, 'MALICIOUS');
  assert.deepEqual(m.findings.map((f) => f.rule), ['HIGH1', 'MED1', 'LOW1']);
  assert.deepEqual(m.notes, ['n1', 'n2']);
});

test('mergeVerdicts: UNKNOWN is worse than SAFE and better than SUSPICIOUS; nothing to merge is null', () => {
  assert.equal(mergeVerdicts([SAFE, verdict('UNKNOWN')]).verdict, 'UNKNOWN');
  assert.equal(mergeVerdicts([verdict('UNKNOWN'), verdict('SUSPICIOUS')]).verdict, 'SUSPICIOUS');
  assert.equal(mergeVerdicts([]), null);
  assert.equal(mergeVerdicts([null, null]), null);
  assert.equal(mergeVerdicts([SAFE]).verdict, 'SAFE');
});

test('mergeVerdicts: equal severities keep their order, and the inputs are not changed', () => {
  const a = verdict('SUSPICIOUS', [finding('A', 'MEDIUM'), finding('B', 'MEDIUM')]);
  const b = verdict('SUSPICIOUS', [finding('C', 'MEDIUM')]);
  const before = JSON.stringify([a, b]);
  assert.deepEqual(mergeVerdicts([a, b]).findings.map((f) => f.rule), ['A', 'B', 'C']);
  assert.equal(JSON.stringify([a, b]), before);
});

// ---- what Jev is handed: the rules that DECIDE, and the one exercise run it reads -----------------------------------
const rr = (kind, generator, v, extra = {}) => ({ kind, generator, verdict: v === null ? null : verdict(v, v === 'SAFE' ? [] : [finding(`F_${kind}_${v}`, v === 'MALICIOUS' ? 'HIGH' : 'MEDIUM')]), ...extra });

test('decisiveRules: the install verdict, every load run, and an API run only when the rules call it MALICIOUS', () => {
  const install = verdict('SAFE');
  assert.deepEqual(decisiveRules({ install, runs: [] }), install);
  assert.equal(decisiveRules({ install, runs: [rr('load', 'template', 'SAFE'), rr('api', 'template', 'SAFE')] }).verdict, 'SAFE');
  const load = decisiveRules({ install, runs: [rr('load', 'template', 'SUSPICIOUS')] });
  assert.equal(load.verdict, 'SUSPICIOUS');
  assert.deepEqual(load.findings.map((f) => f.rule), ['F_load_SUSPICIOUS']);
  const api = decisiveRules({ install, runs: [rr('load', 'template', 'SAFE'), rr('api', 'template', 'SUSPICIOUS'), rr('api', 'llm', 'SUSPICIOUS')] });
  assert.equal(api.verdict, 'SAFE', 'an API run\'s SUSPICIOUS is reported but not decisive (esbuild.serve() listens by design)');
  assert.deepEqual(api.findings, []);
  const bad = decisiveRules({ install, runs: [rr('api', 'llm', 'MALICIOUS')] });
  assert.equal(bad.verdict, 'MALICIOUS');
  assert.deepEqual(bad.findings.map((f) => f.rule), ['F_api_MALICIOUS']);
  assert.equal(decisiveRules({ install: verdict('MALICIOUS', [finding('X')]), runs: [rr('load', 'template', 'SAFE')] }).verdict, 'MALICIOUS', 'the install verdict counts');
  assert.equal(decisiveRules({ install: null, runs: [rr('load', 'template', 'SUSPICIOUS')] }).verdict, 'SUSPICIOUS', 'a missing install verdict is skipped, not fatal');
  assert.equal(decisiveRules({ install, runs: [rr('load', 'template', null)] }).verdict, 'SAFE', 'a run with no verdict is skipped (the outcome already FAILs it)');
  assert.equal(decisiveRules({ install: null, runs: [] }), null);
  assert.equal(decisiveRules({ install }).verdict, 'SAFE', 'runs default to none');
});

test('decisiveRules agrees with combineOutcome on what decides (same rule, one place)', () => {
  for (const [name, runs, expected] of [
    ['load SUSPICIOUS', [rr('load', 'template', 'SUSPICIOUS')], 'REVIEW'],
    ['API SUSPICIOUS', [rr('api', 'template', 'SUSPICIOUS')], 'PASS'],
    ['API MALICIOUS', [rr('api', 'template', 'MALICIOUS')], 'BLOCKED'],
  ]) {
    const full = runs.map((r) => ({ ...r, outcome: { ok: true }, timedOut: false, error: null }));
    const out = combineOutcome(input({ packages: [pkg({ exercise: { skipped: null, runs: full } })] })).outcome;
    assert.equal(out, expected, name);
    const d = decisiveRules({ install: verdict('SAFE'), runs }).verdict;
    assert.equal({ SAFE: 'PASS', SUSPICIOUS: 'REVIEW', MALICIOUS: 'BLOCKED' }[d], expected, `${name}: decisive says ${d}`);
  }
});

test('worstExerciseRun: the run with the worst verdict; ties go to the template API run; none gives null', () => {
  assert.equal(worstExerciseRun([]), null);
  assert.equal(worstExerciseRun(undefined), null);
  const load = rr('load', 'template', 'SAFE'), tpl = rr('api', 'template', 'SAFE'), llm = rr('api', 'llm', 'SAFE');
  assert.equal(worstExerciseRun([load, tpl, llm]), tpl, 'all SAFE: the template API run, which saw the most');
  assert.equal(worstExerciseRun([tpl, load, llm]), tpl, 'order does not matter');
  assert.equal(worstExerciseRun([load]), load, 'a single run');
  const susp = rr('api', 'llm', 'SUSPICIOUS');
  assert.equal(worstExerciseRun([load, tpl, susp]), susp, 'a worse verdict beats the tie-break');
  const mal = rr('load', 'template', 'MALICIOUS');
  assert.equal(worstExerciseRun([tpl, susp, mal]), mal);
  assert.equal(worstExerciseRun([rr('load', 'template', 'SUSPICIOUS'), rr('api', 'template', 'SUSPICIOUS')]).kind, 'api', 'tie between equal verdicts: the template API run');
  assert.equal(worstExerciseRun([rr('load', 'template', null), susp]), susp, 'a run with no verdict counts as SAFE, so it never outranks a judged worse one');
  assert.equal(worstExerciseRun([susp, rr('api', 'template', null)]), susp);
  assert.equal(worstExerciseRun([llm, tpl]), tpl, 'the model-written API run does not get the tie-break, whatever the order');
  assert.equal(worstExerciseRun([load, rr('api', 'llm', 'SAFE'), tpl]), tpl);
  const unk = rr('load', 'template', 'UNKNOWN');
  assert.equal(worstExerciseRun([tpl, unk]), unk, 'a worse verdict beats the tie-break even by one rank (UNKNOWN over SAFE)');
  assert.equal(worstExerciseRun([unk, tpl]), unk);
  const first = rr('api', 'llm', 'SUSPICIOUS'), second = rr('api', 'llm', 'SUSPICIOUS');
  assert.equal(worstExerciseRun([first, second]), first, 'a full tie keeps the earlier run');
});
