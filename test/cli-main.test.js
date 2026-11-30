// `taster check` end to end with the pipeline faked: argument handling, exit codes, JSON output, what is printed
// in which mode. The real pipeline, sandbox and model run only on the VM (test/check.test.js).
import assert from 'node:assert/strict';
import test from 'node:test';
import { EXIT, main } from '../src/cli/taster.js';

const ESC = '\u001b[2J';
const verdict = (v, findings = []) => ({ verdict: v, findings, notes: [] });
const run = (over = {}) => ({ kind: 'load', generator: 'template', env: null, model: null, verdict: verdict('SAFE'), outcome: { ok: true }, timedOut: false, error: null, notes: [], run: { exitCode: 0, durationMs: 1000 }, trace: '/w/t', program: 'x', stdoutTail: '', ...over });
const report = (over = {}) => ({ outcome: 'PASS', reasons: [], project: { name: 'proj', version: '1.0.0', sha256: 'abcdef0123456789' }, workDir: '/w',
  install: { packages: 2, scriptsRun: [], run: { exitCode: 0, durationMs: 5000 }, warnings: [], error: null, verdict: verdict('SAFE'), evidence: '/w/evidence.json', stderrTail: '' },
  packages: [{ name: 'a', version: '1.0.0', scriptNames: ['a'], paths: [], direct: true, group: 'dependencies', scriptsRan: [], metadata: { findings: [] }, claims: { extractor: 'static' }, stageErrors: [],
    comparison: { findings: [], notes: [] }, jev: null, rules: { install: verdict('SAFE'), exercise: verdict('SAFE') }, exercise: { skipped: null, verdict: verdict('SAFE'), notes: [], modelReply: null, runs: [run(), run({ kind: 'api' })] } }],
  timings: { install: 5000, metadata: 1, claims: 1, exercise: 1, compare: 1, total: 5010 }, llm: { calls: [], usd: 0, ledgerUsd: 0 }, notes: [], ...over });

/** Run main() with everything faked; returns the exit code, the printed text and the options checkProject got. */
async function go(argv, { rep = report(), throws, decide = () => ({ use: true }), color = false, live = [] } = {}) {
  const lines = [];
  const seen = {};
  const checkProject = async (dir, opts) => {
    seen.dir = dir; seen.opts = opts;
    opts.progress?.('stage 1  installing', { step: 'install' });
    for (const [p, r] of live) opts.onRun?.(p, r);
    if (throws) throw throws;
    return rep;
  };
  const code = await main(argv, { log: (s = '') => lines.push(String(s)), checkProject, decide, model: 'claude-haiku-5-5', color });
  return { code, lines, text: lines.join('\n'), seen };
}

test('exit codes follow the outcome: PASS 0, BLOCKED 1, REVIEW 2, FAILED 3; an outcome we do not know is FAILED, never PASS', async () => {
  for (const [outcome, code] of [['PASS', 0], ['BLOCKED', 1], ['REVIEW', 2], ['FAILED', 3], ['SURPRISE', 3], [undefined, 3]]) {
    assert.equal((await go(['check', '.'], { rep: report({ outcome }) })).code, code, String(outcome));
  }
  assert.deepEqual(EXIT, { PASS: 0, BLOCKED: 1, REVIEW: 2, FAILED: 3 });
});

test('options reach the pipeline: the model is asked for by default, --no-llm turns it off, the other flags pass through', async () => {
  const d = await go(['check', '/proj']);
  assert.ok(d.seen.dir.endsWith('/proj'));
  assert.deepEqual({ llm: d.seen.opts.llm, fast: d.seen.opts.fast, deep: d.seen.opts.deep, envVariants: d.seen.opts.envVariants }, { llm: true, fast: false, deep: false, envVariants: false });
  const all = await go(['check', '--no-llm', '--fast', '--deep', '--env-variants']);
  assert.deepEqual({ llm: all.seen.opts.llm, fast: all.seen.opts.fast, deep: all.seen.opts.deep, envVariants: all.seen.opts.envVariants }, { llm: false, fast: true, deep: true, envVariants: true });
});

test('the directory defaults to the current one and is made absolute', async () => {
  const d = await go(['check']);
  assert.equal(d.seen.dir, process.cwd());
});

test('human mode: the directory, the LLM line, stage progress, then the report', async () => {
  const d = await go(['check', '/proj']);
  assert.match(d.lines[0], /^TASTER check: \/proj$/);
  assert.match(d.lines[1], /^Running your dependencies in a sandbox with no network/);
  assert.match(d.lines[2], /^Model: ON \(claude-haiku-5-5\)/);
  assert.ok(d.lines.includes('[1/6] Installing the dependency tree in the sandbox (no network)'), 'a step line, not the raw stage line');
  assert.ok(!d.lines.includes('stage 1  installing'));
  assert.match(d.text, /^VERDICT +PASS/m);
  assert.match(d.lines[d.lines.length - 1], /^VERDICT +PASS/, 'the verdict is the last line');
  assert.ok(d.lines.indexOf('[1/6] Installing the dependency tree in the sandbox (no network)') < d.lines.findIndex((l) => l.startsWith('Checked ')));
  // -v: the raw stage line and the long LLM line, and the same verdict block at the end.
  const v = await go(['check', '/proj', '-v']);
  assert.match(v.lines[1], /^LLM stages: ON \(claude-haiku-5-5\)/);
  assert.ok(v.lines.includes('stage 1  installing'));
  assert.ok(!v.lines.some((l) => l.startsWith('[1/')));
  assert.match(v.lines[v.lines.length - 1], /^VERDICT +PASS/);
});

test('the LLM line says why it is off: --no-llm, or what the policy says (no key, TASTER_NO_LLM)', async () => {
  assert.match((await go(['check', '--no-llm'])).text, /^Model: off \(--no-llm\)\. Nothing is sent anywhere\./m);
  assert.match((await go(['check'], { decide: () => ({ use: false, why: 'no API key' }) })).text, /^Model: off \(no API key\)\. Nothing is sent anywhere\./m);
  assert.match((await go(['check', '-v', '--no-llm'])).text, /LLM stages: off \(--no-llm\)/);
  assert.doesNotMatch((await go(['check', '--no-llm'], { decide: () => { throw new Error('asked the policy though --no-llm'); } })).text, /asked the policy/);
});

test('--json: only JSON on the output, ASCII, parseable, with the old field names and every stage beside them', async () => {
  const d = await go(['check', '/proj', '--json'], { rep: report({ outcome: 'REVIEW', project: { name: `p${ESC}`, version: '1', sha256: 'x' } }) });
  assert.equal(d.lines.length, 1, 'nothing but the JSON: no header, no progress, no LLM line');
  assert.match(d.text, /^[\x20-\x7e\n]*$/);
  const j = JSON.parse(d.text);
  assert.equal(j.outcome, 'REVIEW');
  assert.equal(d.code, 2);
  assert.equal(j.packages, 2, 'packages stays the installed COUNT');
  assert.deepEqual(Object.keys(j).sort(), ['error', 'llm', 'notes', 'options', 'outcome', 'packageReports', 'packages', 'project', 'reasons', 'scriptsRun', 'timings', 'verdict', 'warnings', 'workDir'].sort());
  assert.equal(j.verdict.verdict, 'SAFE');
  assert.equal(j.packageReports.length, 1);
  assert.deepEqual(j.options, { llm: true, fast: false, deep: false, envVariants: false });
  assert.equal(j.project.name, `p${ESC}`, 'the ESC survives as data (escaped in the text, not stripped)');
});

test('-v changes nothing in --json (the JSON always holds everything), and no live lines appear in it', async () => {
  const live = [[{ name: 'a', version: '1.0.0' }, run()]];
  const plain = await go(['check', '--json'], { live });
  const verbose = await go(['check', '--json', '-v'], { live });
  assert.equal(verbose.text, plain.text);
});

test('-v prints a live line for each finished run while the check is running; without -v there are none', async () => {
  const live = [[{ name: 'a', version: '1.0.0' }, run()], [{ name: 'a', version: '1.0.0' }, run({ kind: 'api' })]];
  const v = await go(['check', '-v'], { live });
  assert.ok(v.lines.includes('a@1.0.0  load run (require)  SAFE  1.0s'), v.text);
  assert.ok(v.lines.includes('a@1.0.0  template API program  SAFE  1.0s'));
  assert.match(v.text, /Exercise detail \(-v\)/);
  const plain = await go(['check'], { live });
  assert.ok(!plain.text.includes('load run (require)  SAFE'));
  assert.doesNotMatch(plain.text, /Exercise detail/);
});

test('-v never changes the outcome or the exit code', async () => {
  for (const outcome of ['PASS', 'BLOCKED', 'REVIEW', 'FAILED']) {
    assert.equal((await go(['check', '-v'], { rep: report({ outcome }) })).code, EXIT[outcome]);
  }
});

test('--fast reaches the report text: the limit line says only the install was checked', async () => {
  assert.match((await go(['check', '--fast', '-v'])).text, /limit: --fast checks what runs at INSTALL time only/);
  assert.match((await go(['check', '--fast'])).text, /^Not checked: anything that only happens when the code is loaded or called \(--fast\)/m);
  assert.match((await go(['check', '--fast'])).lines.join('\n'), /\[1\/5\] Installing/);
});

test('warnings about flags that do nothing are printed in human mode, not in --json', async () => {
  assert.match((await go(['check', '--fast', '--env-variants'])).text, /warning: --env-variants has no effect with --fast/);
  assert.match((await go(['check', '--deep', '--no-llm'])).text, /warning: --deep has no effect with --no-llm/);
  assert.equal((await go(['check', '--fast', '--env-variants', '--json'])).lines.length, 1);
});

test('a pipeline that throws is FAILED, with the message escaped (human) or as JSON', async () => {
  const human = await go(['check'], { throws: new Error(`no package.json in ${ESC}dir\nnext`) });
  assert.equal(human.code, 3);
  assert.match(human.text, /VERDICT {2}FAILED {3}could not prepare the check: no package\.json in \\x1b\[2Jdir\\x0anext/);
  for (const l of human.lines) assert.match(l, /^[\x20-\x7e]*$/);
  const json = await go(['check', '--json'], { throws: new Error(`bad ${ESC}\u202e`) });
  assert.equal(json.code, 3);
  assert.deepEqual(JSON.parse(json.text), { outcome: 'FAILED', error: `bad ${ESC}\u202e` });
  assert.match(json.text, /^[\x20-\x7e\n]*$/);
  const nonError = await go(['check'], { throws: 'a string' });
  assert.match(nonError.text, /could not prepare the check: a string/);
});

test('a bad argument never starts a check: usage, the escaped complaint, exit FAILED', async () => {
  const d = await go(['check', `-no-llm${ESC}`]);
  assert.equal(d.code, 3);
  assert.equal(d.seen.opts, undefined, 'the pipeline was not called');
  assert.match(d.text, /^usage: taster check/m);
  assert.match(d.text, /error: unknown option: -no-llm\\x1b\[2J/);
  for (const l of d.lines) assert.match(l, /^[\x20-\x7e]*$/);
  const cmd = await go(['scan']);
  assert.equal(cmd.code, 3);
  assert.match(cmd.text, /error: unknown command: scan/);
});

test('no arguments or --help print the usage and exit 0, without running anything; usage lists every flag', async () => {
  for (const argv of [[], ['--help'], ['check', '--help']]) {
    const d = await go(argv);
    assert.equal(d.code, 0, JSON.stringify(argv));
    assert.equal(d.seen.opts, undefined);
    for (const flag of ['--json', '--no-llm', '--fast', '--deep', '--env-variants', '-v']) assert.ok(d.text.includes(flag), `${flag} in the usage`);
    assert.match(d.text, /exit codes: 0 PASS, 1 BLOCKED, 2 REVIEW, 3 FAILED/);
  }
});

test('colour: off by default in tests; with color on, only the VERDICT line is coloured, and the text is the same otherwise', async () => {
  const plain = await go(['check'], { rep: report({ outcome: 'BLOCKED' }) });
  const col = await go(['check'], { rep: report({ outcome: 'BLOCKED' }), color: true });
  assert.ok(!/\x1b/.test(plain.text));
  const result = col.lines.find((l) => /VERDICT +BLOCKED/.test(l));
  assert.match(result, /^\x1b\[1;31mVERDICT +BLOCKED.*\x1b\[0m$/);
  assert.equal(col.text.replace(/\x1b\[[0-9;]*m/g, ''), plain.text);
});

test('--json carries each package\'s Jev result in full, advisory flag and notes included; the human report shows the JEV column', async () => {
  const jev = { label: 'SAFE', pMalicious: 0.02, confidence: 0.98, decision: 'ALLOW', advisory: true, explanation: [], rules: verdict('SAFE'), model: { id: 'jev-lr-placeholder-v1', trainedOn: 'x', samples: 256 }, notes: ['advisory: x'] };
  const rep = report();
  rep.packages[0].jev = jev;
  const j = JSON.parse((await go(['check', '--json'], { rep })).text);
  assert.deepEqual(j.packageReports[0].jev, jev);
  assert.match((await go(['check', '-v'], { rep })).text, /CLAIMS\/CMP +JEV\n.*ALLOW~/);
  assert.match((await go(['check'], { rep })).text, /^JEV +ALLOW~ +learned judge, advisory/m);
});
