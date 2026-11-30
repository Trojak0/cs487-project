// The default `taster check` output: a short, plain-language summary. Pure functions over the report. Everything that
// comes from a package is attacker-controlled, so nothing is printed without escaping, and nothing that changed the
// verdict is left out (the summary may drop detail, never a reason).
import assert from 'node:assert/strict';
import test from 'node:test';
import { STEPS, modelLine, opinionLines, plainFinding, renderSummary, stepLine, stepsFor, summarize } from '../src/cli/summary.js';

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
  packages: [pkg()], timings: { install: 5000, metadata: 10, claims: 200, exercise: 3000, compare: 20, total: 12400 }, llm: { calls: [], usd: 0, ledgerUsd: 0 }, notes: [], ...over });
const text = (r, o) => renderSummary(r, o).join('\n');
const SCRATCH = '/tmp/taster-install-39RFr1/home';

// A project with one hostile dependency (installs from its postinstall) and 19 clean ones.
function hostile(extraPkgs = 19) {
  const evilFindings = [
    finding('CRED_ACCESS', 'HIGH', 'lifecycle:evil:postinstall', `Tried to access credential files (all blocked): ${SCRATCH}/.ssh/id_rsa, ${SCRATCH}/.aws/credentials, ${SCRATCH}/.npmrc`),
    finding('PERSISTENCE_WRITE', 'HIGH', 'lifecycle:evil:postinstall', `Tried to modify startup or persistence files: ${SCRATCH}/.bashrc`),
    finding('EXFIL_PATTERN', 'HIGH', 'lifecycle:evil:postinstall', 'Touched credential files and also tried to send something out (network or DNS): the pattern of stealing a secret'),
    finding('NETWORK_OUT', 'MEDIUM', 'lifecycle:evil:postinstall', 'Tried to reach the network: 192.0.2.1:443/tcp (failed), 10.255.255.254:53/udp (failed)'),
    finding('SPAWN_RECON', 'LOW', 'lifecycle:evil:postinstall', 'Ran system-recon tools: id'),
  ];
  const evil = pkg({ name: 'evil', version: '1.0.0', direct: false, scriptsRan: ['postinstall'], rules: { install: verdict('MALICIOUS', evilFindings), exercise: verdict('SAFE') },
    exercise: { skipped: null, verdict: verdict('SAFE'), notes: [], modelReply: null, runs: [] } });
  const clean = Array.from({ length: extraPkgs }, (_, i) => pkg({ name: `clean${i}`, version: '1.0.0', direct: i < 3 }));
  return report({
    outcome: 'BLOCKED',
    reasons: [{ outcome: 'BLOCKED', stage: 'install', package: 'evil', why: 'install scripts judged MALICIOUS by the rules (CRED_ACCESS, PERSISTENCE_WRITE, EXFIL_PATTERN)' }],
    install: { ...report().install, packages: 20, scriptsRun: [{ package: 'evil', event: 'postinstall' }], verdict: verdict('MALICIOUS', evilFindings) },
    packages: [evil, ...clean],
  });
}

// ---------------------------------------------------------------- steps and the model line
test('steps: six, in pipeline order; --fast has no exercise step', () => {
  assert.deepEqual(STEPS.map((s) => s.id), ['install', 'metadata', 'claims', 'exercise', 'compare', 'judge']);
  assert.deepEqual(stepsFor({ fast: false }).map((s) => s.id), STEPS.map((s) => s.id));
  assert.deepEqual(stepsFor({ fast: true }).map((s) => s.id), ['install', 'metadata', 'claims', 'compare', 'judge']);
});
test('stepLine: [n/total] by the step\'s place in the plan, plain words, and a heads-up on the slow step only', () => {
  assert.equal(stepLine('install', { fast: false }), '[1/6] Installing the dependency tree in the sandbox (no network)');
  assert.match(stepLine('exercise', { fast: false }), /^\[4\/6\] Running each direct dependency in the sandbox {3}<- the slow step, it can sit here a while$/);
  assert.equal(stepLine('compare', { fast: true }), '[4/5] Comparing what packages claim with what they did');
  assert.doesNotMatch(stepLine('claims', { fast: false }), /slow/);
  assert.equal(stepLine('nonsense', { fast: false }), null);
  assert.equal(stepLine('exercise', { fast: true }), null);      // a step that is not in this run's plan prints nothing
});
test('modelLine: says plainly whether the key is used and what leaves the machine', () => {
  assert.match(modelLine({ use: true }, { model: 'claude-haiku-5-5' }), /^Model: ON \(claude-haiku-5-5\)\. .*sent to the API/);
  assert.match(modelLine({ use: false, why: 'no API key found' }, {}), /^Model: off \(no API key found\)\. Nothing is sent anywhere/);
  assert.match(modelLine({ use: false }, { asked: true }), /^Model: off \(--no-llm\)\. Nothing is sent anywhere/);
  assert.doesNotMatch(modelLine({ use: false, why: 'x\u001b[2Jy' }, {}), /\u001b/);
});

// ---------------------------------------------------------------- plain-language findings
test('plainFinding: credential reads, persistence, network and exfil in plain words, scratch paths shown as ~/', () => {
  const f = hostile().packages[0].rules.install.findings;
  assert.equal(plainFinding(f[0]), 'tried to read credential files: ~/.ssh/id_rsa, ~/.aws/credentials, ~/.npmrc');
  assert.equal(plainFinding(f[1]), 'tried to change a startup file: ~/.bashrc');
  assert.match(plainFinding(f[2]), /^touched credential files and also tried to send something out/);
  assert.equal(plainFinding(f[3]), 'tried to connect out: 192.0.2.1:443/tcp (blocked by the sandbox), 10.255.255.254:53/udp (blocked by the sandbox)');
});
test('plainFinding: a credential access that SUCCEEDED does not say "tried to"', () => {
  const f = finding('CRED_ACCESS', 'HIGH', 'o', `Accessed credential files (1 succeeded, 0 blocked): ${SCRATCH}/.npmrc`);
  assert.match(plainFinding(f), /^read credential files: ~\/\.npmrc$/);
});
test('plainFinding: a rule with no plain sentence falls back to its own summary (a finding is never dropped for lack of a translation)', () => {
  assert.equal(plainFinding(finding('SOME_NEW_RULE', 'HIGH', 'o', 'It did a new thing')), 'It did a new thing');
});
test('plainFinding: escapes, clips and never contains a control character or a newline', () => {
  const s = plainFinding(finding('SOME_NEW_RULE', 'HIGH', 'o', `bad \u001b[2J name\nnext ${'x'.repeat(500)}`));
  assert.ok(/^[\x20-\x7e]*$/.test(s), s);
  assert.ok(s.length <= 230, s.length);
});

// ---------------------------------------------------------------- the summary
test('clean project: coverage line and one line for each install script that ran, in plain words; no table, no rule IDs', () => {
  const r = report({
    install: { ...report().install, packages: 18, scriptsRun: [{ package: 'esbuild', event: 'postinstall' }] },
    packages: [pkg({ name: 'esbuild', version: '0.28.2', scriptsRan: ['postinstall'], direct: false }), pkg({ name: 'a' }), pkg({ name: 'b' }), pkg({ name: 'c' })],
  });
  const out = text(r);
  assert.match(out, /^Checked 18 packages: 1 install script traced, 3 of 3 direct dependencies loaded and run\./m);
  assert.match(out, /^ {2}esbuild's postinstall ran and did nothing suspicious: no credential files, no network, no startup files\.$/m);
  assert.doesNotMatch(out, /PACKAGE|INSTALL +EXERCISE|CRED_ACCESS|\[HIGH\]/);
});
test('the coverage line counts only direct dependencies whose every run finished cleanly as "loaded and run"', () => {
  const crashed = pkg({ name: 'x', exercise: { skipped: null, verdict: verdict('SAFE'), notes: [], modelReply: null, runs: [runRec({ outcome: { ok: false, reason: 'exit 134' } })] } });
  const out = text(report({ packages: [pkg({ name: 'a' }), pkg({ name: 'b' }), crashed] }));
  assert.match(out, /2 of 3 direct dependencies loaded and run/);
});
test('--fast: the coverage line says the exercise was skipped instead of counting runs', () => {
  const out = text(report({ install: { ...report().install, packages: 5 }, packages: [pkg({ exercise: { skipped: '--fast', runs: [] } })] }), { fast: true });
  assert.match(out, /^Checked 5 packages: no install scripts ran\. The exercise step was skipped \(--fast\)\.$/m);
});

test('a hostile dependency: named with where it ran, what it did in plain words, and how many others were fine', () => {
  const out = text(hostile());
  assert.match(out, /^evil@1\.0\.0 {2}\(its postinstall script\)$/m);
  assert.match(out, /^ {2}- tried to read credential files: ~\/\.ssh\/id_rsa, ~\/\.aws\/credentials, ~\/\.npmrc$/m);
  assert.match(out, /^ {2}- tried to change a startup file: ~\/\.bashrc$/m);
  assert.match(out, /^ {2}- tried to connect out: 192\.0\.2\.1:443\/tcp \(blocked by the sandbox\)/m);
  assert.match(out, /^The other 19 packages looked fine\.$/m);
  assert.match(out, /\(\+1 minor note, see -v\)/);          // the LOW SPAWN_RECON finding is counted, not listed
  assert.doesNotMatch(out, /SPAWN_RECON|Ran system-recon/);
});

test('a REVIEW package says nothing is proven and a person should read it', () => {
  const p = pkg({ name: 'some-package', version: '2.1.0', scriptsRan: ['postinstall'], direct: false,
    rules: { install: verdict('SUSPICIOUS', [finding('NETWORK_OUT', 'MEDIUM', 'lifecycle:some-package:postinstall', 'Tried to reach the network: 203.0.113.9:443/tcp (failed)')]), exercise: verdict('SAFE') } });
  const out = text(report({ outcome: 'REVIEW', packages: [p, pkg({ name: 'ok' })], reasons: [{ outcome: 'REVIEW', stage: 'install', package: 'some-package', why: 'install scripts judged SUSPICIOUS by the rules (NETWORK_OUT)' }] }));
  assert.match(out, /^some-package@2\.1\.0 {2}\(its postinstall script\)$/m);
  assert.match(out, /^ {2}- tried to connect out: 203\.0\.113\.9:443\/tcp \(blocked by the sandbox\)$/m);
  assert.match(out, /^Nothing here is proven malicious, but a person should read it before installing\.$/m);
});

test('an exercise-stage reason lists that run\'s findings under "when it is loaded or called"', () => {
  const run = runRec({ verdict: verdict('MALICIOUS', [finding('CRED_ACCESS', 'HIGH', 'exercise:q', `Tried to access credential files (all blocked): ${SCRATCH}/.ssh/id_rsa`)]) });
  const q = pkg({ name: 'q', version: '3.0.0', exercise: { skipped: null, verdict: verdict('MALICIOUS'), notes: [], modelReply: null, runs: [run] } });
  const out = text(report({ outcome: 'BLOCKED', packages: [q], reasons: [{ outcome: 'BLOCKED', stage: 'exercise', package: 'q@3.0.0', why: 'load run (require) judged MALICIOUS by the rules (CRED_ACCESS)' }] }));
  assert.match(out, /^q@3\.0\.0 {2}\(when it is loaded or called\)$/m);
  assert.match(out, /- tried to read credential files: ~\/\.ssh\/id_rsa/);
});

test('NOTHING that decided the outcome is left out: every BLOCKED/REVIEW/FAILED reason\'s package appears in the summary', () => {
  const r = report({
    outcome: 'BLOCKED',
    packages: [pkg({ name: 'm', version: '1.0.0' }), pkg({ name: 'n', version: '1.0.0', comparison: { findings: [finding('CLAIM_CONTRADICTED', 'HIGH', 'compare', 'It says it never touches the network but it did')], notes: [] } }),
      pkg({ name: 'o', version: '1.0.0', metadata: { findings: [finding('DEPENDENCY_NOT_FROM_REGISTRY', 'HIGH', 'metadata', 'A dependency comes from a git URL')] } })],
    reasons: [
      { outcome: 'BLOCKED', stage: 'exercise', package: 'm@1.0.0', why: 'load run judged MALICIOUS' },
      { outcome: 'REVIEW', stage: 'compare', package: 'n@1.0.0', why: 'claims vs behavior: CLAIM_CONTRADICTED' },
      { outcome: 'REVIEW', stage: 'metadata', package: 'o@1.0.0', why: 'manifest: DEPENDENCY_NOT_FROM_REGISTRY' },
      { outcome: 'FAILED', stage: 'exercise', package: 'zz@9.9.9', why: 'load run produced no evidence' },
    ],
  });
  const out = text(r);
  for (const id of ['m@1.0.0', 'n@1.0.0', 'o@1.0.0', 'zz@9.9.9']) assert.ok(out.includes(id), id);
  assert.match(out, /It says it never touches the network but it did/);       // compare finding, via the fallback sentence
  assert.match(out, /A dependency comes from a git URL/);
});

test('a project-level reason (no package) is still printed: the install failed', () => {
  const out = text(report({ outcome: 'FAILED', reasons: [{ outcome: 'FAILED', stage: 'install', package: null, why: 'install failed: ENOTFOUND' }] }));
  assert.match(out, /install failed: ENOTFOUND/);
});

test('a failed run is printed with its own reason, and the project is not called fine', () => {
  const out = text(report({ outcome: 'FAILED', reasons: [{ outcome: 'FAILED', stage: 'exercise', package: 'nat@1.2.3', why: 'load run (require) did not finish cleanly: exit 134, so what the package does after that was not observed' }], packages: [pkg({ name: 'nat', version: '1.2.3' })] }));
  assert.match(out, /^nat@1\.2\.3 {2}could not be fully checked: load run \(require\) did not finish cleanly: exit 134/m);
  assert.doesNotMatch(out, /looked fine/);
});

// ---------------------------------------------------------------- opinions and verdict
const opinions = (r, o) => opinionLines(r, o);
test('TASTER, JEV and VERDICT lines on a clean PASS (JEV advisory)', () => {
  const r = report({ packages: [pkg({ jev: { decision: 'ALLOW', advisory: true, pMalicious: 0.02 } })] });
  assert.deepEqual(opinions(r), [
    'TASTER   PASS     nothing suspicious at install time or when loaded',
    'JEV      ALLOW~   learned judge, advisory (does not decide)',
    'VERDICT  PASS     Safe to run: npm ci',
  ]);
});
test('--fast PASS says install time only', () => {
  assert.equal(opinions(report(), { fast: true })[0], 'TASTER   PASS     nothing suspicious at install time');
});
test('BLOCKED: JEV names the package when it agrees; TASTER and VERDICT say what to do', () => {
  const r = hostile();
  r.packages[0].jev = { decision: 'BLOCK', advisory: true, pMalicious: 0.99 };
  assert.deepEqual(opinions(r), [
    'TASTER   BLOCKED  rules and sandbox runs: a dependency behaved maliciously',
    'JEV      BLOCK~   learned judge, advisory (does not decide): evil@1.0.0',
    'VERDICT  BLOCKED  Do not install.',
  ]);
});
test('JEV shows its most severe decision across packages, and a disagreement says so and who decides', () => {
  const r = report({ outcome: 'BLOCKED', packages: [pkg({ name: 'a', jev: { decision: 'ALLOW', advisory: true } }), pkg({ name: 'b', jev: { decision: 'ALLOW', advisory: true } })], reasons: [{ outcome: 'BLOCKED', stage: 'exercise', package: 'a@1.0.0', why: 'x' }] });
  assert.match(opinions(r)[1], /^JEV {6}ALLOW~ {3}learned judge, advisory \(does not decide\): disagrees with TASTER, which decides$/);
  const r2 = report({ packages: [pkg({ name: 'a', jev: { decision: 'ALLOW', advisory: true } }), pkg({ name: 'b', jev: { decision: 'MANUAL_REVIEW', advisory: true } })] });
  assert.match(opinions(r2)[1], /^JEV {6}REVIEW~ {2}.*disagrees with TASTER/);
});
test('JEV: no result is "-", a stage error is ERROR, a trained (non-advisory) result says it decides', () => {
  assert.match(opinions(report())[1], /^JEV {6}- {8}not run/);
  assert.match(opinions(report({ outcome: 'FAILED', reasons: [{ outcome: 'FAILED', stage: 'jev', package: 'p@1.0.0', why: 'the jev stage failed: boom' }], packages: [pkg({ stageErrors: [{ stage: 'jev', error: 'boom' }] })] }))[1], /^JEV {6}ERROR/);
  assert.match(opinions(report({ packages: [pkg({ jev: { decision: 'ALLOW', advisory: false } })] }))[1], /^JEV {6}ALLOW {4}learned judge \(trained: it decides\)$/);
});
test('TASTER leaves Jev out: a trained Jev BLOCK on an otherwise clean run shows TASTER PASS, JEV BLOCK and VERDICT BLOCKED', () => {
  const r = report({ outcome: 'BLOCKED', reasons: [{ outcome: 'BLOCKED', stage: 'jev', package: 'p@1.0.0', why: 'Jev BLOCK (p=0.990)' }], packages: [pkg({ jev: { decision: 'BLOCK', advisory: false, pMalicious: 0.99 } })] });
  const o = opinions(r);
  assert.match(o[0], /^TASTER {3}PASS/);
  assert.match(o[1], /^JEV {6}BLOCK /);
  assert.match(o[2], /^VERDICT {2}BLOCKED/);
});
test('FAILED: TASTER says the check could not complete, JEV says it did not run on an incomplete check, VERDICT says it is not a pass', () => {
  const o = opinions(report({ outcome: 'FAILED', reasons: [{ outcome: 'FAILED', stage: 'install', package: null, why: 'install failed' }] }));
  assert.deepEqual(o, [
    'TASTER   FAILED   the check could not complete',
    'JEV      -        not run on an incomplete check',
    'VERDICT  FAILED   This is NOT a pass: some of it could not be observed.',
  ]);
});

// ---------------------------------------------------------------- the end of the output
test('PASS: one "not checked" line with the time, no report path; the VERDICT line is the last line of the output', () => {
  const lines = renderSummary(report());
  const out = lines.join('\n');
  assert.match(out, /^Not checked: behavior that depends on the date, hostname or environment\. Checked in 12\.4s\.$/m);
  assert.doesNotMatch(out, /Full report|report\.json|Next:/);
  assert.match(lines[lines.length - 1], /^VERDICT {2}PASS/);
  assert.ok(lines.findIndex((l) => /^Not checked/.test(l)) < lines.findIndex((l) => /^TASTER/.test(l)));
});
test('--fast PASS names what was not checked', () => {
  assert.match(text(report(), { fast: true }), /^Not checked: anything that only happens when the code is loaded or called \(--fast\)\. Checked in 12\.4s\.$/m);
});
test('BLOCKED: a Next line (remove it, npm ls shows what pulls it in), then time and report path, then the opinion block ending in VERDICT', () => {
  const lines = renderSummary(hostile());
  const i = lines.indexOf('Next: remove evil from the project (npm ls evil shows what pulls it in), then run taster check again.');
  assert.ok(i > 0);
  assert.equal(lines[i + 1], 'Checked in 12.4s. Full report: /w/report.json');
  assert.match(lines[lines.length - 1], /^VERDICT {2}BLOCKED/);
});
test('a package name that is not a plain npm name is escaped and never put in a command to copy', () => {
  const r = hostile();
  r.packages[0].name = 'evil; rm -rf ~';
  r.reasons[0].package = 'evil; rm -rf ~';
  const out = text(r);
  assert.doesNotMatch(out, /npm ls evil; rm/);
  assert.match(out, /^Next: remove the package named above from the project/m);
});
test('REVIEW and FAILED have their own Next lines', () => {
  const rev = renderSummary(report({ outcome: 'REVIEW', reasons: [{ outcome: 'REVIEW', stage: 'install', package: 'sp', why: 'x' }], packages: [pkg({ name: 'sp', version: '2.1.0', rules: { install: verdict('SUSPICIOUS', [finding('NETWORK_OUT', 'MEDIUM', 'lifecycle:sp:postinstall')]), exercise: verdict('SAFE') }, scriptsRan: ['postinstall'] })] }));
  assert.match(rev.join('\n'), /^Next: find out why sp does this \(its README and source\)\. If you can't explain it, don't install\.$/m);
  const failed = renderSummary(report({ outcome: 'FAILED', reasons: [{ outcome: 'FAILED', stage: 'exercise', package: 'nat@1.2.3', why: 'no evidence' }] }));
  assert.match(failed.join('\n'), /^Next: run it again\. If it fails the same way, treat nat@1\.2\.3 as unchecked and decide yourself \(-v shows exactly why\)\.$/m);
});

test('every line is printable ASCII with no newline, whatever the package wrote', () => {
  const ugly = 'x\u001b[2J‮\nnext\u0000';
  const r = hostile();
  r.packages[0].name = `ev${ugly}`;
  r.packages[0].rules.install.findings[0].summary = `Tried to access credential files (all blocked): ${SCRATCH}/${ugly}`;
  r.reasons[0].package = `ev${ugly}`;
  for (const l of renderSummary(r)) assert.ok(/^[\x20-\x7e]*$/.test(l), JSON.stringify(l));
  assert.ok(renderSummary(r).length > 5);
});

test('summarize returns the structure the renderer prints (so the logic is testable apart from the words)', () => {
  const s = summarize(hostile());
  assert.equal(s.culprits.length, 1);
  assert.equal(s.culprits[0].id, 'evil@1.0.0');
  assert.equal(s.culprits[0].bullets.length, 4);
  assert.equal(s.culprits[0].minor, 1);
  assert.equal(s.others, 19);
});

test('an outcome we do not know (or none) is rendered as FAILED, never PASS and never a crash', () => {
  for (const outcome of ['SURPRISE', undefined, null]) {
    const out = text(report({ outcome }));
    assert.match(out, /^VERDICT {2}FAILED {3}This is NOT a pass/m, String(outcome));
    assert.doesNotMatch(out, /PASS/);
  }
});

test('a BLOCKED reason whose package has no findings to list still prints the reason itself (an empty block would hide why it was blocked)', () => {
  const out = text(report({ outcome: 'BLOCKED', packages: [pkg({ name: 'bare', version: '1.0.0' })], reasons: [{ outcome: 'BLOCKED', stage: 'install', package: 'bare', why: 'install scripts judged MALICIOUS by the rules (X)' }] }));
  assert.match(out, /^bare@1\.0\.0 {2}\(while installing\)$/m);
  assert.match(out, /^ {2}- install scripts judged MALICIOUS by the rules \(X\)$/m);
});

test('FAILED never says the other packages "looked fine", even when there are other packages (they may simply not have been observed)', () => {
  const out = text(report({ outcome: 'FAILED', packages: [pkg({ name: 'nat', version: '1.2.3' }), pkg({ name: 'x' }), pkg({ name: 'y' })], reasons: [{ outcome: 'FAILED', stage: 'exercise', package: 'nat@1.2.3', why: 'no evidence' }] }));
  assert.doesNotMatch(out, /looked fine/);
  assert.match(out, /^nat@1\.2\.3 {2}could not be fully checked/m);
});

test('the same finding caught by two runs (load and API) is listed once, not twice', () => {
  const f = () => finding('CRED_ACCESS', 'HIGH', 'exercise:q', `Tried to access credential files (all blocked): ${SCRATCH}/.ssh/id_rsa`);
  const q = pkg({ name: 'q', version: '3.0.0', exercise: { skipped: null, verdict: verdict('MALICIOUS'), notes: [], modelReply: null, runs: [
    runRec({ verdict: verdict('MALICIOUS', [f()]) }), runRec({ kind: 'api', verdict: verdict('MALICIOUS', [f(), finding('NETWORK_OUT', 'MEDIUM', 'exercise:q', 'Tried to reach the network: 192.0.2.1:443/tcp (failed)')]) })] } });
  const r = report({ outcome: 'BLOCKED', packages: [q], reasons: [{ outcome: 'BLOCKED', stage: 'exercise', package: 'q@3.0.0', why: 'x' }] });
  assert.equal(summarize(r).culprits[0].bullets.length, 2);
  assert.equal(text(r).split('\n').filter((l) => /tried to read credential files/.test(l)).length, 1);
  assert.equal(text(r).split('\n').filter((l) => /tried to connect out/.test(l)).length, 1);
});

test('plainFinding: a DNS lookup reads as "tried to look up names", like the other bullets', () => {
  assert.equal(plainFinding(finding('DNS_LOOKUP', 'MEDIUM', 'o', 'Looked up names: exfil.taster.invalid, exfil.taster.invalid.example.edu')),
    'tried to look up names: exfil.taster.invalid, exfil.taster.invalid.example.edu');
});
