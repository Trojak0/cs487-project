// What `taster check` prints. Pure functions over the report from checkProject(), so each row, headline and
// escape is a unit test. Everything from a package (name, version, script events, findings, notes, program
// text, stderr) is attacker-controlled: nothing may reach the terminal except printable ASCII.
import assert from 'node:assert/strict';
import test from 'node:test';
import { hasFindings, llmLine, packageRow, programLines, renderReport, runLine } from '../src/cli/render.js';

const finding = (rule, severity = 'HIGH', origin = 'lifecycle:p:postinstall', summary = `${rule} happened`) => ({ rule, severity, origin, summary, evidence: [] });
const verdict = (v, findings = [], notes = []) => ({ verdict: v, findings, notes });
const runRec = (over = {}) => ({ kind: 'load', generator: 'template', env: null, model: null, verdict: verdict('SAFE'), outcome: { ok: true }, timedOut: false, error: null, notes: [],
  run: { exitCode: 0, durationMs: 1100, timedOut: false }, trace: '/w/trace/x', program: '// generated', stdoutTail: '', ...over });
const pkg = (over = {}) => ({ name: 'p', version: '1.0.0', scriptNames: ['p'], paths: ['node_modules/p'], direct: true, group: 'dependencies', scriptsRan: [],
  metadata: { findings: [] }, claims: { extractor: 'static' }, stageErrors: [], comparison: { findings: [], notes: [] }, jev: null,
  exercise: { skipped: null, verdict: verdict('SAFE'), notes: [], modelReply: null, runs: [runRec(), runRec({ kind: 'api' })] },
  rules: { install: verdict('SAFE'), exercise: verdict('SAFE') }, ...over });
const report = (over = {}) => ({ outcome: 'PASS', reasons: [], project: { name: 'proj', version: '1.0.0', sha256: 'abcdef0123456789' }, workDir: '/w',
  install: { packages: 1, scriptsRun: [], run: { exitCode: 0, durationMs: 5000, timedOut: false }, warnings: [], error: null, verdict: verdict('SAFE'), evidence: '/w/evidence.json', stderrTail: '' },
  packages: [pkg()], timings: { install: 5000, metadata: 10, claims: 200, exercise: 3000, compare: 20, total: 8300 }, llm: { calls: [], usd: 0, ledgerUsd: 0 }, notes: [], ...over });
const text = (r, o) => renderReport(r, o).join('\n');
const withExercise = (runs, extra = {}) => pkg({ exercise: { skipped: null, verdict: verdict('SAFE'), notes: [], modelReply: null, runs, ...extra } });

// ---------------------------------------------------------------- the report

test('a clean project: the summary, the table with one row per package, and a PASS headline', () => {
  const out = text(report());
  assert.match(out, /1 packages installed/);
  assert.match(out, /No install scripts ran/);
  assert.match(out, /Install-time rules verdict for the whole tree.*SAFE/);
  const lines = out.split('\n');
  const head = lines.find((l) => l.startsWith('PACKAGE'));
  for (const col of ['INSTALL', 'EXERCISE', 'META', 'CLAIMS/CMP']) assert.ok(head.includes(col), col);
  const row = lines.find((l) => l.startsWith('p@1.0.0 (dep)'));
  assert.match(row, /SAFE\/SAFE/);
  assert.match(out, /RESULT: PASS .*npm ci/);
});

test('each outcome has its own headline; FAILED says it is not a pass', () => {
  assert.match(text(report({ outcome: 'BLOCKED' })), /RESULT: BLOCKED .*Do not install/);
  assert.match(text(report({ outcome: 'REVIEW' })), /RESULT: REVIEW .*read the findings/);
  const failed = text(report({ outcome: 'FAILED' }));
  assert.match(failed, /RESULT: FAILED/);
  assert.match(failed, /NOT a pass/);
  assert.doesNotMatch(failed, /RESULT: PASS/);
});

test('--fast: the PASS headline and the limit line say only the install was checked; otherwise the limit names the exercise', () => {
  const fast = text(report(), { fast: true });
  assert.match(fast, /limit: --fast checks what runs at INSTALL time only/);
  assert.doesNotMatch(fast, /or on require\(\)/);
  const full = text(report());
  assert.match(full, /limit: only direct dependencies are exercised/);
  assert.match(full, /or on require\(\)/);
});

test('install summary: scripts that ran are listed; a deleted trace (TRACE_MISSING) is not "no install scripts ran"', () => {
  const ran = text(report({ install: { ...report().install, scriptsRun: [{ pid: 1, package: 'esbuild', event: 'postinstall' }] } }));
  assert.match(ran, /1 install script\(s\) ran: esbuild postinstall/);
  const missing = text(report({ install: { ...report().install, verdict: verdict('MALICIOUS', [finding('TRACE_MISSING', 'HIGH', 'lifecycle:evil:postinstall')]) } }));
  assert.match(missing, /1 install script\(s\) ran with no trace left/);
  assert.doesNotMatch(missing, /No install scripts ran/);
});

test('install findings that belong to no installed package (lifecycle:unknown) get their own section: fail loud', () => {
  const out = text(report({ install: { ...report().install, verdict: verdict('SUSPICIOUS', [finding('NETWORK_OUT', 'MEDIUM', 'lifecycle:unknown')]) } }));
  assert.match(out, /Install-script findings not tied to an installed package/);
  assert.match(out, /lifecycle:unknown {2}\[MEDIUM\] NETWORK_OUT/);
});

test('install findings that a listed package already shows are not repeated as loose', () => {
  const f = finding('CRED_ACCESS', 'HIGH', 'lifecycle:p:postinstall');
  const out = text(report({ install: { ...report().install, scriptsRun: [{ pid: 1, package: 'p', event: 'postinstall' }], verdict: verdict('MALICIOUS', [f]) },
    packages: [pkg({ scriptsRan: ['postinstall'], rules: { install: verdict('MALICIOUS', [f]), exercise: verdict('SAFE') } })] }));
  assert.doesNotMatch(out, /not tied to an installed package/);
});

test('Why: every reason with its stage and package, worst first as given', () => {
  const out = text(report({ outcome: 'BLOCKED', reasons: [
    { outcome: 'BLOCKED', stage: 'exercise', package: 'evil@1.0.0', why: 'load run (require) judged MALICIOUS by the rules (CRED_ACCESS)' },
    { outcome: 'REVIEW', stage: 'compare', package: 'evil@1.0.0', why: 'claims vs behavior: CLAIM_CONTRADICTED' }] }));
  const lines = out.split('\n');
  const i = lines.indexOf('Why:');
  assert.ok(i >= 0);
  assert.match(lines[i + 1], /BLOCKED +stage exercise +evil@1\.0\.0: load run/);
  assert.match(lines[i + 2], /REVIEW +stage compare +evil@1\.0\.0: claims vs behavior/);
  assert.doesNotMatch(text(report()), /Why:/, 'no reasons, no section');
});

test('install error: the message and the stderr tail are shown', () => {
  const out = text(report({ outcome: 'FAILED', install: { ...report().install, error: 'npm exited 1', stderrTail: 'npm ERR! one\nnpm ERR! two' }, packages: [] }));
  assert.match(out, /install error: npm exited 1/);
  assert.match(out, /npm ERR! one/);
  assert.match(out, /npm ERR! two/);
});

test('notes, warnings and install-verdict notes are printed; time, model spend and the report path close the report', () => {
  const out = text(report({ notes: ['--fast: stage 4 skipped'], install: { ...report().install, warnings: ['sandbox warning'], verdict: verdict('SAFE', [], ['No install scripts ran, so there was nothing to analyze.']) },
    llm: { calls: [{}, {}], usd: 0.0123, ledgerUsd: 0.0123 } }));
  for (const n of ['note: --fast: stage 4 skipped', 'note: sandbox warning', 'note: No install scripts ran']) assert.ok(out.includes(n), n);
  assert.match(out, /LLM: 2 call\(s\), \$0\.0123 \(ledger delta \$0\.0123\)/);
  assert.match(out, /time: install 5\.0s, .*exercise 3\.0s.*total 8\.3s/);
  assert.match(out, /report: \/w\/report\.json/);
});

test('Jev is not wired in yet, so no Jev column or line appears', () => {
  assert.doesNotMatch(text(report({ packages: [pkg({ rules: { install: verdict('SUSPICIOUS', [finding('X', 'MEDIUM')]), exercise: null } })] })), /jev/i);
});

// ---------------------------------------------------------------- the table row

test('row: the name carries (dep) or (dev) for direct dependencies and nothing for transitive ones', () => {
  assert.equal(packageRow(pkg()).name, 'p@1.0.0 (dep)');
  assert.equal(packageRow(pkg({ group: 'devDependencies' })).name, 'p@1.0.0 (dev)');
  assert.equal(packageRow(pkg({ direct: false, group: null })).name, 'p@1.0.0');
});

test('row install cell: "-" only when nothing ran and the rules found nothing', () => {
  assert.equal(packageRow(pkg()).install, '-');
  assert.equal(packageRow(pkg({ scriptsRan: ['postinstall'], rules: { install: verdict('SAFE'), exercise: null } })).install, 'SAFE');
  assert.equal(packageRow(pkg({ scriptsRan: ['postinstall'], rules: { install: verdict('SUSPICIOUS', [finding('X', 'MEDIUM')]), exercise: null } })).install, 'SUSP');
  assert.equal(packageRow(pkg({ scriptsRan: ['postinstall'], rules: { install: verdict('MALICIOUS', [finding('X')]), exercise: null } })).install, 'MAL');
  // a script whose trace was deleted is not in scriptsRan, but its TRACE_MISSING finding must not read as "-"
  assert.equal(packageRow(pkg({ scriptsRan: [], rules: { install: verdict('MALICIOUS', [finding('TRACE_MISSING')]), exercise: null } })).install, 'MAL');
});

test('row exercise cell: load / template API / model API, one slot each, - where that run did not happen, FAIL for no evidence', () => {
  const ex = (...runs) => packageRow(withExercise(runs)).exercise;
  assert.equal(ex(runRec(), runRec({ kind: 'api' })), 'SAFE/SAFE/-');
  assert.equal(ex(runRec(), runRec({ kind: 'api', verdict: verdict('SUSPICIOUS', [finding('X', 'MEDIUM')]) })), 'SAFE/SUSP/-');
  assert.equal(ex(runRec({ verdict: verdict('MALICIOUS', [finding('X')]) }), runRec({ kind: 'api' })), 'MAL/SAFE/-');
  assert.equal(ex(runRec(), runRec({ kind: 'api' }), runRec({ kind: 'api', generator: 'llm' })), 'SAFE/SAFE/SAFE');
  assert.equal(ex(runRec({ verdict: null })), 'FAIL/-/-');
  assert.equal(ex(runRec(), runRec({ kind: 'api', verdict: null })), 'SAFE/FAIL/-');
  assert.equal(ex(runRec(), runRec({ kind: 'api', generator: 'llm', verdict: verdict('SUSPICIOUS', [finding('X', 'MEDIUM')]) }), runRec({ kind: 'api' })), 'SAFE/SAFE/SUSP');
  assert.equal(packageRow(pkg({ exercise: { skipped: '--fast', runs: [], verdict: null, notes: [], modelReply: null } })).exercise, 'skipped');
  assert.equal(packageRow(pkg({ direct: false, exercise: { skipped: 'not a direct dependency', runs: [], verdict: null, notes: [], modelReply: null } })).exercise, '-');
  assert.equal(packageRow(pkg({ stageErrors: [{ stage: 'exercise', error: 'boom' }], exercise: { skipped: 'the exercise stage failed (see stage errors)', runs: [], verdict: null, notes: [], modelReply: null } })).exercise, 'ERROR');
});

test('row exercise cell: with env variants the WORST load run is shown, and a missing one is FAIL', () => {
  const cell = (...runs) => packageRow(withExercise(runs)).exercise;
  assert.equal(cell(runRec(), runRec({ env: { NODE_ENV: 'production' }, verdict: verdict('MALICIOUS', [finding('X')]) }), runRec({ kind: 'api' })), 'MAL/SAFE/-');
  assert.equal(cell(runRec(), runRec({ env: { NODE_ENV: 'production' }, verdict: null }), runRec({ kind: 'api' })), 'FAIL/SAFE/-');
});

test('row exercise cell: a malicious run outranks a run with no evidence (BLOCKED wins over FAILED)', () => {
  assert.equal(packageRow(withExercise([runRec({ verdict: null }), runRec({ env: { NODE_ENV: 'production' }, verdict: verdict('MALICIOUS', [finding('X')]) })])).exercise, 'MAL/-/-');
  assert.equal(packageRow(withExercise([runRec(), runRec({ kind: 'api', verdict: null }), runRec({ kind: 'api', generator: 'llm', verdict: verdict('MALICIOUS', [finding('X')]) })])).exercise, 'SAFE/FAIL/MAL');
  // a template run that is only SUSP does not hide a model run that is SAFE, and the other way round
  assert.equal(packageRow(withExercise([runRec(), runRec({ kind: 'api', verdict: verdict('SUSPICIOUS', [finding('X', 'MEDIUM')]) }), runRec({ kind: 'api', generator: 'llm' })])).exercise, 'SAFE/SUSP/SAFE');
});

test('details: a transitive package says so, and compare notes are shown', () => {
  const out = text(report({ packages: [pkg({ name: 'deep', direct: false, group: null, comparison: { findings: [finding('C', 'MEDIUM', 'compare')], notes: ['claims were static only'] } })] }));
  assert.match(out, /\ndeep@1\.0\.0 {2}transitive/);
  assert.match(out, /compare {4}note: claims were static only/);
});

test('row metadata and claims cells: the worst finding (INFO facts do not count for metadata)', () => {
  const m = (...sev) => packageRow(pkg({ metadata: { findings: sev.map((s, i) => finding(`M${i}`, s, 'metadata')) } })).metadata;
  assert.equal(m(), 'ok');
  assert.equal(m('INFO'), 'ok');
  assert.equal(m('LOW'), 'LOW');
  assert.equal(m('INFO', 'MEDIUM', 'LOW'), 'MED');
  assert.equal(m('HIGH', 'LOW'), 'HIGH');
  const c = (extractor, ...sev) => packageRow(pkg({ claims: extractor === null ? null : { extractor }, comparison: { findings: sev.map((s, i) => finding(`C${i}`, s, 'compare')) } })).claims;
  assert.equal(c('static'), 'static ok');
  assert.equal(c('llm', 'MEDIUM'), 'llm MED');
  assert.equal(c('llm', 'MEDIUM', 'HIGH'), 'llm HIGH');
  assert.equal(c(null), 'none ok');
});

test('hasFindings: any finding, any run without evidence or with an error, or a metadata finding above LOW', () => {
  assert.equal(hasFindings(pkg()), false);
  assert.equal(hasFindings(pkg({ rules: { install: verdict('SUSPICIOUS', [finding('X', 'MEDIUM')]), exercise: null } })), true);
  assert.equal(hasFindings(withExercise([runRec({ verdict: null })])), true);
  assert.equal(hasFindings(withExercise([runRec({ error: 'x' })])), true);
  assert.equal(hasFindings(withExercise([runRec({ verdict: verdict('SUSPICIOUS', [finding('X', 'MEDIUM')]) })])), true);
  assert.equal(hasFindings(pkg({ comparison: { findings: [finding('UNDECLARED_NETWORK', 'MEDIUM', 'compare')], notes: [] } })), true);
  assert.equal(hasFindings(pkg({ metadata: { findings: [finding('NO_REPOSITORY', 'LOW', 'metadata')] } })), false);
  assert.equal(hasFindings(pkg({ metadata: { findings: [finding('HAS_INSTALL_SCRIPT', 'INFO', 'metadata')] } })), false, 'an INFO fact is not a finding');
  assert.equal(hasFindings(pkg({ metadata: { findings: [finding('TYPOSQUAT', 'MEDIUM', 'metadata')] } })), true);
  assert.equal(hasFindings(pkg({ stageErrors: [{ stage: 'claims', error: 'x' }] })), true);
});

// ---------------------------------------------------------------- the details

test('details: only packages with findings get a section, with every stage that has something to say', () => {
  const bad = pkg({ name: 'evil', direct: true,
    rules: { install: verdict('MALICIOUS', [finding('CRED_ACCESS', 'HIGH', 'lifecycle:evil:postinstall', 'read ~/.ssh/id_rsa')]), exercise: null },
    scriptsRan: ['postinstall'],
    comparison: { findings: [finding('CLAIM_CONTRADICTED', 'HIGH', 'compare', 'says offline, connected')], notes: [] },
    metadata: { findings: [finding('TYPOSQUAT', 'HIGH', 'metadata', 'looks like lodash')] },
    exercise: { skipped: null, verdict: verdict('MALICIOUS'), notes: ['a note from the exercise'], modelReply: null,
      runs: [runRec({ verdict: verdict('MALICIOUS', [finding('NETWORK_OUT', 'HIGH', 'exercise:evil', 'connect 192.0.2.1:443')]) }), runRec({ kind: 'api' })] } });
  const out = text(report({ outcome: 'BLOCKED', packages: [pkg({ name: 'quiet' }), bad] }));
  assert.match(out, /\nevil@1\.0\.0 .*dependencies; ran postinstall/);
  assert.doesNotMatch(out, /\nquiet@1\.0\.0 {2}/, 'a quiet package has a table row only');
  for (const frag of ['install    rules MALICIOUS', '[HIGH] CRED_ACCESS', 'exercise   load run (require): MALICIOUS', '[HIGH] NETWORK_OUT', 'note: a note from the exercise',
    'compare    claims (static) vs behavior', '[HIGH] CLAIM_CONTRADICTED', '[HIGH] TYPOSQUAT']) assert.ok(out.includes(frag), frag);
  assert.doesNotMatch(out, /exercise {3}template API program: SAFE/, 'a clean run is not listed');
});

test('details: a run with no evidence says NO EVIDENCE and why; an env variant is named; an API SUSPICIOUS is marked advisory', () => {
  const out = text(report({ packages: [withExercise([
    runRec({ verdict: null, error: 'the trace holds no process of the test program' }),
    runRec({ env: { NODE_ENV: 'production' }, verdict: verdict('SUSPICIOUS', [finding('X', 'MEDIUM')]) }),
    runRec({ kind: 'api', verdict: verdict('SUSPICIOUS', [finding('LISTEN', 'MEDIUM', 'exercise:p')]) }),
  ])] }));
  assert.match(out, /load run \(require\): NO EVIDENCE: the trace holds no process/);
  assert.match(out, /load run \(require\) with NODE_ENV=production: SUSPICIOUS/);
  assert.match(out, /template API program: SUSPICIOUS.*only MALICIOUS decides for an API run/);
  assert.doesNotMatch(out.split('\n').find((l) => l.includes('with NODE_ENV=production: SUSPICIOUS')), /only MALICIOUS decides/, 'a load run is not advisory');
});

test('details: a stage error is shown for its package', () => {
  const out = text(report({ outcome: 'FAILED', packages: [pkg({ stageErrors: [{ stage: 'claims', error: 'claims bug' }] })] }));
  assert.match(out, /claims +stage failed: claims bug/);
});

// ---------------------------------------------------------------- escaping

const ESC = '\u001b[31m', C1 = '\u009b', NL = '\n', RLO = '‮', LS = String.fromCharCode(0x2028);
test('escaping: nothing package-controlled reaches the output except printable ASCII, in the table, the details, Why, notes and errors', () => {
  const hostile = `evil${ESC}${C1}${NL}${RLO}${LS}x`;
  const f = (rule) => finding(rule, 'HIGH', `lifecycle:${hostile}:post`, `summary ${hostile}`);
  const p = pkg({
    name: `@${hostile}/pkg`, version: `1.0.0${hostile}`, group: hostile, scriptsRan: [hostile], scriptNames: [hostile],
    metadata: { findings: [f('M')] }, claims: { extractor: hostile }, comparison: { findings: [f('C')], notes: [hostile] },
    stageErrors: [{ stage: hostile, error: hostile }],
    rules: { install: verdict('MALICIOUS', [f('R')], [hostile]), exercise: null },
    exercise: { skipped: null, verdict: null, notes: [hostile], modelReply: { program: hostile, rationale: hostile, callsPlanned: [hostile], safety: { ok: false, problems: [{ rule: hostile, detail: hostile }] }, model: hostile },
      runs: [runRec({ env: { [hostile]: hostile }, model: hostile, generator: 'llm', error: hostile, notes: [hostile], program: hostile, stdoutTail: hostile, verdict: verdict('MALICIOUS', [f('E')]) })] },
  });
  const r = report({
    outcome: 'BLOCKED', project: { name: hostile, version: hostile, sha256: `${hostile}0123456789abcdef` }, workDir: `/w/${hostile}`,
    reasons: [{ outcome: 'BLOCKED', stage: hostile, package: hostile, why: hostile }],
    install: { packages: 1, scriptsRun: [{ pid: 1, package: hostile, event: hostile }], run: { exitCode: 1 }, warnings: [hostile], error: hostile, stderrTail: `${hostile}\n${hostile}`, verdict: verdict('MALICIOUS', [f('I')], [hostile]), evidence: null },
    packages: [p], notes: [hostile],
  });
  for (const verbose of [false, true]) {
    const lines = renderReport(r, { verbose });
    assert.ok(lines.length > 20);
    for (const l of lines) assert.match(l, /^[\x20-\x7e]*$/, `${verbose ? 'verbose' : 'normal'}: ${JSON.stringify(l)}`);
  }
});

test('escaping: a hostile report (wrong types, missing fields) never throws and still prints only printable ASCII', () => {
  const r = report({ packages: [pkg({ name: 5, version: null, scriptsRan: [], metadata: null, claims: undefined, comparison: null, rules: null })], notes: [undefined, null, 7] });
  let lines;
  assert.doesNotThrow(() => { lines = renderReport(r, { verbose: true }); });
  for (const l of lines) assert.match(l, /^[\x20-\x7e]*$/);
});

// ---------------------------------------------------------------- -v

const modelRun = (over = {}) => runRec({ kind: 'api', generator: 'llm', model: 'claude-haiku-5-5', run: { exitCode: 0, durationMs: 4800, timedOut: false }, ...over });
const modelPkg = (program, extra = {}) => withExercise([runRec(), runRec({ kind: 'api' }), modelRun({ program })], {
  modelReply: { program, rationale: 'calls the documented API', callsPlanned: ['sum(1, 2)', 'format("x")'], safety: { ok: true, problems: [] }, model: 'claude-haiku-5-5' }, ...extra });

test('-v: every run of every exercised package is listed, clean or not; without -v only packages with findings get details', () => {
  const r = report({ packages: [pkg()] });
  const v = text(r, { verbose: true });
  assert.match(v, /Exercise detail \(-v\)/);
  assert.match(v, /load run \(require\) +SAFE +1\.1s +exit 0/);
  assert.match(v, /template API program +SAFE/);
  const plain = text(r);
  assert.doesNotMatch(plain, /Exercise detail/);
  assert.doesNotMatch(plain, /load run \(require\) +SAFE/);
});

test('-v: the model\'s program is shown, labelled as the MODEL\'s and not the package\'s, with its rationale and planned calls', () => {
  const v = text(report({ packages: [modelPkg("const p = require('demo-pkg');\np.sum(1, 2);")] }), { verbose: true });
  assert.match(v, /model API program \(claude-haiku-5-5\) +SAFE +4\.8s/);
  assert.match(v, /THE MODEL'S PROGRAM/);
  assert.match(v, /not the package's code/);
  assert.ok(v.includes("    | const p = require('demo-pkg');"));
  assert.ok(v.includes('    | p.sum(1, 2);'));
  assert.match(v, /rationale: calls the documented API/);
  assert.match(v, /calls planned: sum\(1, 2\), format\("x"\)/);
});

test('-v: the template program is not printed (it is the same generic program for every package)', () => {
  const v = text(report({ packages: [pkg({ exercise: { skipped: null, verdict: verdict('SAFE'), notes: [], modelReply: null, runs: [runRec({ program: 'TEMPLATE-SOURCE-MARKER' }), runRec({ kind: 'api', program: 'TEMPLATE-SOURCE-MARKER' })] } })] }), { verbose: true });
  assert.ok(!v.includes('TEMPLATE-SOURCE-MARKER'));
});

test('-v: a long program is cut at 60 lines and says how many were left out and where the full text is', () => {
  const program = Array.from({ length: 100 }, (_, i) => `// line ${i + 1}`).join('\n');
  const v = text(report({ packages: [modelPkg(program)] }), { verbose: true });
  assert.ok(v.includes('    | // line 60'));
  assert.ok(!v.includes('    | // line 61'));
  assert.match(v, /\.\.\. 40 more line\(s\); full text in \/w\/report\.json/);
});

test('-v: a model program the filter rejected is shown as NOT run, with the reasons', () => {
  const bad = "require('child_process').execSync('id')";
  const p = withExercise([runRec(), runRec({ kind: 'api' })], { notes: ['model program not used: rejected by the static filter'],
    modelReply: { program: bad, rationale: 'x', callsPlanned: [], safety: { ok: false, problems: [{ rule: 'NO_CHILD_PROCESS', detail: 'child_process' }] }, model: 'claude-haiku-5-5' } });
  const v = text(report({ packages: [p] }), { verbose: true });
  assert.match(v, /model program NOT run/);
  assert.match(v, /NO_CHILD_PROCESS \(child_process\)/);
  assert.ok(v.includes("    | require('child_process').execSync('id')"));
});

test('-v: the program\'s own output is shown (capped, labelled, without the summary marker line)', () => {
  const out = Array.from({ length: 12 }, (_, i) => `progress ${i + 1}`).join('\n');
  const v = text(report({ packages: [withExercise([runRec(), runRec({ kind: 'api' }), modelRun({ stdoutTail: `${out}\nTASTER_EXERCISE_SUMMARY {"x":1}\n` })])] }), { verbose: true });
  assert.match(v, /program output/);
  assert.ok(v.includes('    > progress 1'));
  assert.ok(v.includes('    > progress 8'));
  assert.ok(!v.includes('    > progress 9'));
  assert.ok(!v.includes('TASTER_EXERCISE_SUMMARY'));
  assert.match(v, /\.\.\. 4 more line\(s\)/);
});

test('-v: a skipped or failed exercise says so; packages that were not exercised are not listed', () => {
  const v = text(report({ packages: [pkg({ direct: false, exercise: { skipped: 'not a direct dependency', runs: [], verdict: null, notes: [], modelReply: null } })] }), { verbose: true });
  assert.doesNotMatch(v, /Exercise detail/, 'nothing was exercised, so there is nothing to detail');
});

test('-v changes nothing but the extra section: same headline, same table, same Why', () => {
  const r = report({ outcome: 'REVIEW', reasons: [{ outcome: 'REVIEW', stage: 'compare', package: 'p@1.0.0', why: 'x' }] });
  const plain = renderReport(r, {});
  const verbose = renderReport(r, { verbose: true });
  for (const l of plain.filter((x) => /^(PACKAGE|p@1\.0\.0|Why:|\s+REVIEW +stage|RESULT)/.test(x))) assert.ok(verbose.includes(l), l);
});

// ---------------------------------------------------------------- program text, run lines, the LLM line

test('programLines: capped lines and width, tabs and CR tidied, everything escaped; non-strings give nothing', () => {
  assert.deepEqual(programLines('a\nb'), { lines: ['a', 'b'], omitted: 0 });
  assert.equal(programLines(Array.from({ length: 100 }, (_, i) => `l${i}`).join('\n')).lines.length, 60);
  assert.equal(programLines(Array.from({ length: 100 }, (_, i) => `l${i}`).join('\n')).omitted, 40);
  assert.equal(programLines(Array.from({ length: 61 }, (_, i) => `l${i}`).join('\n')).omitted, 1);
  assert.equal(programLines(Array.from({ length: 60 }, (_, i) => `l${i}`).join('\n')).omitted, 0);
  const long = programLines('x'.repeat(500)).lines[0];
  assert.equal(long.length, 200);
  assert.ok(long.endsWith('...'));
  assert.deepEqual(programLines('a\tb\r\nc'), { lines: ['a  b', 'c'], omitted: 0 });
  assert.deepEqual(programLines(`a${ESC}b${C1}`).lines, ['a\\x1b[31mb\\x9b']);
  for (const bad of [undefined, null, 5, {}, [], '']) assert.deepEqual(programLines(bad), { lines: [], omitted: 0 });
  assert.equal(programLines('a\nb\nc', { maxLines: 2 }).omitted, 1);
});

test('runLine: package, run label, verdict, seconds', () => {
  const p = { name: 'esbuild', version: '0.25.0' };
  assert.equal(runLine(p, runRec()), 'esbuild@0.25.0  load run (require)  SAFE  1.1s');
  assert.equal(runLine(p, runRec({ kind: 'api', verdict: verdict('MALICIOUS', [finding('X')]) })), 'esbuild@0.25.0  template API program  MALICIOUS  1.1s');
  assert.equal(runLine(p, modelRun()), 'esbuild@0.25.0  llm API program (claude-haiku-5-5)  SAFE  4.8s');
  assert.match(runLine(p, runRec({ env: { NODE_ENV: 'production' } })), /load run \(require\) with NODE_ENV=production {2}SAFE/);
  assert.match(runLine(p, runRec({ verdict: null, error: 'no trace' })), /NO EVIDENCE: no trace/);
  assert.match(runLine(p, runRec({ timedOut: true, verdict: verdict('UNKNOWN') })), /UNKNOWN \(timed out\)/);
  assert.match(runLine({ name: `a${ESC}`, version: `1${C1}` }, runRec({ model: `m${ESC}`, generator: 'llm' })), /^[\x20-\x7e]*$/);
});

test('llmLine: says plainly whether the model is on and what it sees, off by option, or off and why', () => {
  const on = llmLine({ use: true }, { model: 'claude-haiku-5-5' });
  assert.match(on, /^LLM stages: ON \(claude-haiku-5-5\)/);
  assert.match(on, /package files/i);
  assert.match(on, /sent to the API/);
  assert.match(on, /--no-llm/);
  assert.match(llmLine({ use: false, why: 'LLM disabled by option' }, { asked: true }), /^LLM stages: off \(--no-llm\)/);
  assert.match(llmLine({ use: false, why: 'no API key' }, {}), /^LLM stages: off \(no API key\)/);
  assert.match(llmLine({ use: false, why: 'TASTER_NO_LLM=1' }, {}), /off \(TASTER_NO_LLM=1\)/);
  assert.match(llmLine({ use: false, why: `x${ESC}` }, {}), /^[\x20-\x7e]*$/);
  assert.match(llmLine({ use: false, why: 'no API key' }, {}), /static claims and template test programs only/i);
});
