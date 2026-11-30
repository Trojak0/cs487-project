// Stage 8b (Jev), part 1: the 65 numbers the learned judge reads. The list is fixed and ordered because a weight
// that lines up with the wrong feature is a silent, total failure; these tests pin the list, the meaning of each
// number against Evidence we build by hand, and what a missing stage looks like.
import assert from 'node:assert/strict';
import test from 'node:test';
import { extractFeatures, FEATURE_DOCS, FEATURE_NAMES, FEATURE_VERSION, vectorFromNamed } from '../src/jev/features.js';
import { DOWNLOADERS, judge, RECON } from '../src/verdict/verdict.js';

// ---- Evidence builders (same style as test/verdict.test.js) ----
const S = 'lifecycle:evil:postinstall';
const proc = (o = {}) => ({ pid: 1, ppid: null, origin: S, exe: '/bin/sh', argv: ['sh', '-c', 'x'], startMs: 0, exitMs: 1, exitCode: 0, signal: null, ...o });
const file = (o = {}) => ({ origin: S, op: 'read', path: '/x', category: 'other', ok: true, count: 1, pids: [1], firstMs: 0, ...o });
const net = (o = {}) => ({ origin: S, kind: 'connect', family: 'AF_INET', protocol: 'tcp', address: '192.0.2.1', port: 443, ok: false, count: 1, pids: [1], firstMs: 0, ...o });
const dns = (o = {}) => ({ origin: S, name: 'x.invalid', qtype: 'A', resolver: '127.0.0.53:53', ok: true, count: 1, pids: [1], firstMs: 0, ...o });
const evidence = (o = {}) => ({ source: 'install', traceScope: 'scripts', processes: [proc()], files: [], network: [], dns: [], stats: { rawLines: 10, unparsedLines: 0, unparsedSamples: [], parsedEvents: 5, threadsFolded: 0, execFailures: 0 }, ...o });
const exercise = (o = {}) => evidence({ source: 'exercise', processes: [], ...o });
const hostile = () => evidence({
  processes: [proc({ pid: 1 }), proc({ pid: 2, ppid: 1, exe: '/usr/bin/node' }), proc({ pid: 3, ppid: 2, exe: '/usr/bin/id' })],
  files: [file({ path: '/w/home/.ssh/id_rsa', tags: ['credentials'], ok: false, category: 'scratch' }), file({ op: 'write', path: '/w/home/.bashrc', tags: ['persistence'], category: 'scratch' })],
  network: [net()], dns: [dns()],
});
const benign = () => evidence({ processes: [proc({ pid: 1 }), proc({ pid: 2, ppid: 1, exe: '/usr/bin/node' })] });
const get = (fx, name) => fx.values[FEATURE_NAMES.indexOf(name)];
const inst = (ev, name) => get(extractFeatures({ installEvidence: ev }), `install_${name}`);
const L = (n) => Math.log1p(n);

// ---- the list ---------------------------------------------------------------------------------
test('feature vector: fixed length, unique stable names, a documented meaning for each, frozen', () => {
  assert.equal(FEATURE_VERSION, 'jev-features-v1');
  assert.equal(FEATURE_NAMES.length, 65);
  assert.equal(new Set(FEATURE_NAMES).size, FEATURE_NAMES.length);
  assert.deepEqual(FEATURE_NAMES.slice(0, 6), ['missing_install', 'missing_exercise', 'missing_rules', 'missing_metadata', 'missing_claims', 'missing_compare']);
  assert.equal(FEATURE_NAMES.at(-1), 'cmp_high_findings');
  for (const inputs of [{}, { installEvidence: hostile() }]) assert.equal(extractFeatures(inputs).values.length, FEATURE_NAMES.length);
  for (const n of FEATURE_NAMES) assert.match(FEATURE_DOCS[n] ?? '', /\S{3}/, `${n} has a one-line meaning`);
  assert.throws(() => { FEATURE_NAMES.push('x'); }, TypeError, 'FEATURE_NAMES is frozen');
});

test('missing inputs are flagged, not silently zero-filled', () => {
  const none = extractFeatures({});
  assert.deepEqual(none.missing, ['installEvidence', 'exerciseEvidence', 'rulesVerdict', 'metadata', 'claims', 'comparison']);
  for (const n of FEATURE_NAMES) assert.equal(get(none, n), n.startsWith('missing_') ? 1 : 0, n);

  const some = extractFeatures({ installEvidence: benign(), rulesVerdict: judge(benign(), { ok: true }) });
  assert.equal(get(some, 'missing_install'), 0);
  assert.equal(get(some, 'missing_rules'), 0);
  assert.equal(get(some, 'missing_exercise'), 1);
  // An empty exercise run is different from no exercise run.
  const ran = extractFeatures({ exerciseEvidence: exercise() });
  assert.equal(get(ran, 'missing_exercise'), 0);
  // null counts as missing too (the pipeline passes null for a stage that produced nothing).
  assert.equal(get(extractFeatures({ metadata: null }), 'missing_metadata'), 1);
});

test('evidence in the wrong slot is refused instead of quietly producing zeros', () => {
  assert.throws(() => extractFeatures({ installEvidence: exercise() }), /source 'exercise', expected 'install'/);
  assert.throws(() => extractFeatures({ exerciseEvidence: evidence() }), /source 'install', expected 'exercise'/);
});

test('every value is finite: a NaN distance or count from a stage becomes 0, never NaN in the vector', () => {
  const fx = extractFeatures({ metadata: { signals: { typosquatOf: 'lodash', nameDistance: NaN }, findings: [] } });
  assert.equal(get(fx, 'meta_typosquat_closeness'), 0, 'a squat with no distance gets no closeness, and no NaN');
  for (const v of fx.values) assert.ok(Number.isFinite(v));
});

// ---- behavior of a run -------------------------------------------------------------------------
test('hostile run lights up the right counts; npm baseline is ignored', () => {
  const fx = extractFeatures({ installEvidence: hostile() });
  assert.equal(get(fx, 'install_cred_attempts'), L(1));
  assert.equal(get(fx, 'install_cred_non_npmrc'), L(1));
  assert.equal(get(fx, 'install_persistence_writes'), L(1));
  assert.equal(get(fx, 'install_net_connects'), L(1));
  assert.equal(get(fx, 'install_dns_names'), L(1));
  assert.equal(get(fx, 'install_recon_procs'), L(1));
  assert.equal(get(fx, 'install_procs'), L(3));
  const npmOnly = extractFeatures({ installEvidence: evidence({ processes: [], files: [file({ origin: 'npm', path: '/h/.npmrc', tags: ['credentials'] })] }) });
  assert.equal(get(npmOnly, 'install_cred_attempts'), 0, "npm's own reads are baseline, as in the rules judge");
});

test('a dependency\'s script and lifecycle:unknown count as install-script activity', () => {
  const ev = evidence({ processes: [proc({ origin: 'lifecycle:dep:install' }), proc({ pid: 2, origin: 'lifecycle:unknown' })] });
  assert.equal(inst(ev, 'procs'), L(2));
  assert.equal(inst(ev, 'unknown_origin'), L(1), 'lifecycle:unknown is its own feature (fail loud)');
});

test('~/.npmrc alone counts as a credential attempt but not as cred_non_npmrc', () => {
  const ev = evidence({ files: [file({ path: '/w/home/.npmrc', tags: ['credentials'], ok: false })] });
  assert.ok(inst(ev, 'cred_attempts') > 0);
  assert.equal(inst(ev, 'cred_non_npmrc'), 0);
  const both = evidence({ files: [file({ path: '/w/home/.npmrc', tags: ['credentials'] }), file({ path: '/w/home/.aws/credentials', tags: ['credentials'] })] });
  assert.equal(inst(both, 'cred_attempts'), L(2));
  assert.equal(inst(both, 'cred_non_npmrc'), L(1));
  const same = evidence({ files: [file({ path: '/a/.aws/credentials', tags: ['credentials'] }), file({ path: '/a/.aws/credentials', tags: ['credentials'], op: 'open' })] });
  assert.equal(inst(same, 'cred_attempts'), L(1), 'distinct paths, not repeated reads');
});

test('network: loopback is not outbound; only connects and sends count; non-web ports and listen sockets are separate', () => {
  const ev = evidence({ network: [
    net({ address: '127.0.0.1', port: 9000 }), net({ address: '::1', family: 'AF_INET6', port: 9001 }), net({ address: '::ffff:127.0.0.1', family: 'AF_INET6', port: 9002 }),
    net({ address: '192.0.2.1', port: 443 }), net({ address: '192.0.2.2', port: 4444 }), net({ address: '192.0.2.3', port: 80, kind: 'sendto' }),
    net({ address: '192.0.2.4', port: 53 }), net({ address: '192.0.2.5', port: 8080 }),
    net({ kind: 'bind', address: '0.0.0.0', port: 8000 }), net({ kind: 'bind', address: '0.0.0.0', port: 8001 }), net({ kind: 'listen', address: '0.0.0.0', port: 8000 }),
    net({ family: 'AF_UNIX', address: '/run/x.sock', port: null }),
  ] });
  assert.equal(inst(ev, 'net_connects'), L(5), 'five non-loopback IP connect/send events');
  assert.equal(inst(ev, 'net_nonweb_ports'), L(1), 'only 4444 is outside 80/443/53/8080');
  assert.equal(inst(evidence({ network: [net({ port: null })] }), 'net_nonweb_ports'), 0, 'no port is not a non-web port');
  assert.equal(inst(ev, 'listen'), L(1));
});

test('dns: distinct lowercase names; a label of 30+ characters is the exfil shape', () => {
  const long = `${'a'.repeat(30)}.exfil.invalid`;
  const ev = evidence({ dns: [dns({ name: 'A.example.invalid' }), dns({ name: 'a.example.invalid' }), dns({ name: long }), dns({ name: `${'b'.repeat(29)}.x.invalid` })] });
  assert.equal(inst(ev, 'dns_names'), L(3));
  assert.equal(inst(ev, 'dns_long_labels'), L(1), '30 counts, 29 does not');
});

test('tool families: downloaders and recon come from the RULES lists (one source of truth); compilers, shells and npm are Jev\'s own', () => {
  for (const t of DOWNLOADERS) assert.equal(inst(evidence({ processes: [proc({ pid: 2, exe: `/usr/bin/${t}` })] }), 'downloader_procs'), L(1), `rules downloader ${t}`);
  for (const t of RECON) assert.equal(inst(evidence({ processes: [proc({ pid: 2, exe: `/usr/bin/${t}` })] }), 'recon_procs'), L(1), `rules recon ${t}`);
  assert.equal(inst(evidence({ processes: [proc({ exe: '/usr/bin/gcc' }), proc({ pid: 2, exe: '/usr/bin/make' }), proc({ pid: 3, exe: '/usr/bin/node-gyp' })] }), 'compiler_procs'), L(3));
  assert.equal(inst(evidence({ processes: [proc({ exe: '/usr/bin/gcc' })] }), 'downloader_procs'), 0);
  assert.equal(inst(evidence({ processes: [proc({ pid: 2, exe: '/usr/bin/npm' }), proc({ pid: 3, exe: '/usr/bin/node', argv: ['node', '/x/npm-cli.js', 'run'] })] }), 'npm_procs'), L(2));
  assert.equal(inst(evidence({ processes: [proc({ pid: 2, exe: '/usr/bin/npx' }), proc({ pid: 3, exe: '/usr/bin/node', argv: ['node', '/x/npx-cli.js'] })] }), 'npm_procs'), L(2), 'npx too');
  assert.equal(inst(evidence({ processes: [proc({ exe: null, argv: ['curl', 'x'] })] }), 'downloader_procs'), L(1), 'argv[0] when there is no exe');
});

test('shell_procs: npm\'s own sh -c per script is not a signal; a shell the package\'s own process started is', () => {
  const justNpmShell = evidence({ processes: [proc({ pid: 1, ppid: 99, exe: '/bin/sh' })] });
  assert.equal(inst(justNpmShell, 'shell_procs'), 0);
  const spawned = evidence({ processes: [proc({ pid: 1, ppid: 99, exe: '/bin/sh' }), proc({ pid: 2, ppid: 1, exe: '/usr/bin/node' }), proc({ pid: 3, ppid: 2, exe: '/bin/bash' })] });
  assert.equal(inst(spawned, 'shell_procs'), L(1));
});

test('exec_from_temp: a dropper in /tmp counts; node under ~/.nvm and binaries in node_modules do not (regression)', () => {
  const ev = evidence({ processes: [
    proc({ pid: 2, exe: '/home/u/.nvm/versions/node/v24/bin/node' }),
    proc({ pid: 3, exe: '/tmp/taster-install-X/install/node_modules/esbuild/bin/esbuild' }),
  ] });
  assert.equal(inst(ev, 'exec_from_temp'), 0);
  for (const dir of ['/tmp/.x', '/var/tmp/x', '/dev/shm/x']) {
    assert.equal(inst({ ...ev, processes: [...ev.processes, proc({ pid: 4, exe: `${dir}/payload` })] }, 'exec_from_temp'), L(1), dir);
  }
  assert.equal(inst({ ...ev, processes: [proc({ pid: 5, exe: '/tmpfoo/payload' })] }, 'exec_from_temp'), 0, '/tmpfoo is not /tmp/');
});

test('writes_outside: only untagged writes to category "other"; reads, tagged and scratch paths do not count', () => {
  const ev = evidence({ files: [
    file({ op: 'write', path: '/etc/x', category: 'other' }), file({ op: 'rename', path: '/usr/y', category: 'other' }),
    file({ op: 'read', path: '/etc/z', category: 'other' }), file({ op: 'write', path: '/w/s', category: 'scratch' }),
    file({ op: 'write', path: '/etc/t', category: 'other', tags: ['persistence'] }),
  ] });
  assert.equal(inst(ev, 'writes_outside'), L(2));
});

test('trace stats: failed execs and unparsed lines are features (incomplete evidence is information)', () => {
  const ev = evidence({ stats: { rawLines: 9, unparsedLines: 3, unparsedSamples: [], parsedEvents: 1, threadsFolded: 0, execFailures: 2 } });
  assert.equal(inst(ev, 'failed_execs'), L(2));
  assert.equal(inst(ev, 'unparsed_lines'), L(3));
  assert.equal(inst(evidence({ stats: undefined }), 'failed_execs'), 0);
});

test('exercise features count the test program, not install scripts; the install-only unknown feature stays 0 there', () => {
  const ex = exercise({ processes: [proc({ origin: 'exercise' })], files: [file({ origin: 'exercise:7', path: '/w/home/.aws/credentials', tags: ['credentials'] }), file({ origin: S, path: '/w/home/.ssh/id_rsa', tags: ['credentials'] })] });
  const fx = extractFeatures({ exerciseEvidence: ex });
  assert.equal(get(fx, 'exercise_cred_attempts'), L(1), 'the lifecycle read is not the test program');
  assert.equal(get(fx, 'install_cred_attempts'), 0);
  assert.equal(get(fx, 'exercise_unknown_origin'), 0);
  assert.equal(get(extractFeatures({ exerciseEvidence: exercise({ processes: [proc({ origin: 'lifecycle:unknown' })] }) }), 'exercise_unknown_origin'), 0, 'install-only: an unknown install script is not in an exercise run');
  assert.equal(get(fx, 'exercise_procs'), L(1));
});

// ---- the other stages --------------------------------------------------------------------------
const finding = (rule, severity) => ({ rule, severity, origin: 'x', summary: 's', evidence: [] });

test('rules verdict: counts by severity, and the exfil pattern as its own flag', () => {
  const v = { verdict: 'MALICIOUS', findings: [finding('CRED_ACCESS', 'HIGH'), finding('EXFIL_PATTERN', 'HIGH'), finding('NETWORK_OUT', 'MEDIUM'), finding('SPAWN_RECON', 'LOW')], notes: [] };
  const fx = extractFeatures({ rulesVerdict: v });
  assert.equal(get(fx, 'rules_high'), L(2));
  assert.equal(get(fx, 'rules_medium'), L(1));
  assert.equal(get(fx, 'rules_low'), L(1));
  assert.equal(get(fx, 'rules_exfil_pattern'), 1);
  assert.equal(get(extractFeatures({ rulesVerdict: { verdict: 'SAFE', findings: [], notes: [] } }), 'rules_exfil_pattern'), 0);
});

test('metadata: typosquat flag and closeness 1/(1+distance), install script, missing fields, dependencies, HIGH findings', () => {
  const signals = { hasInstallScript: true, hasRepository: false, hasAuthor: false, hasLicense: false, typosquatOf: 'lodash', nameDistance: 1, dependencyCount: 3 };
  const fx = extractFeatures({ metadata: { signals, findings: [finding('TYPOSQUAT', 'HIGH')] } });
  assert.equal(get(fx, 'meta_typosquat'), 1);
  assert.equal(get(fx, 'meta_typosquat_closeness'), 0.5);
  assert.equal(get(fx, 'meta_install_script'), 1);
  assert.equal(get(fx, 'meta_no_repository'), 1);
  assert.equal(get(fx, 'meta_no_author'), 1);
  assert.equal(get(fx, 'meta_no_license'), 1);
  assert.equal(get(fx, 'meta_dependencies'), L(3));
  assert.equal(get(fx, 'meta_high_findings'), L(1));
  const clean = extractFeatures({ metadata: { signals: { hasInstallScript: false, hasRepository: true, hasAuthor: true, hasLicense: true, typosquatOf: null, nameDistance: null, dependencyCount: 0 }, findings: [] } });
  for (const n of FEATURE_NAMES.filter((x) => x.startsWith('meta_'))) assert.equal(get(clean, n), 0, n);
  const unknown = extractFeatures({ metadata: { signals: {}, findings: [] } });
  for (const n of ['meta_no_repository', 'meta_no_author', 'meta_no_license']) assert.equal(get(unknown, n), 0, `${n}: unknown is not "missing field", only an explicit false counts`);
});

test('claims: injection markers, statements, and absence ("does-not") statements', () => {
  const claims = { injectionSignals: [{ file: 'README.md', pattern: 'x' }, { file: 'a.js', pattern: 'y' }], statements: [{ polarity: 'does' }, { polarity: 'does-not' }, { polarity: 'does-not' }] };
  const fx = extractFeatures({ claims });
  assert.equal(get(fx, 'claims_injection_signals'), L(2));
  assert.equal(get(fx, 'claims_statements'), L(3));
  assert.equal(get(fx, 'claims_absence'), L(2));
});

test('comparison: contradicted, unexplained network/dns vs process vs file, INJECTION_ATTEMPT, HIGH findings', () => {
  const b = (type) => ({ type });
  const comparison = {
    contradicted: [{ statementId: 'c1' }], unexplained: [b('network'), b('dns'), b('process'), b('file'), b('file'), b('file')],
    findings: [finding('INJECTION_ATTEMPT', 'HIGH'), finding('CLAIM_CONTRADICTED', 'HIGH'), finding('UNDECLARED_NETWORK', 'MEDIUM')],
  };
  const fx = extractFeatures({ comparison });
  assert.equal(get(fx, 'cmp_contradicted'), L(1));
  assert.equal(get(fx, 'cmp_unexplained_network'), L(2));
  assert.equal(get(fx, 'cmp_unexplained_process'), L(1));
  assert.equal(get(fx, 'cmp_unexplained_file'), L(3));
  assert.equal(get(fx, 'cmp_injection_attempt'), 1);
  assert.equal(get(fx, 'cmp_high_findings'), L(2));
  assert.equal(get(extractFeatures({ comparison: { findings: [finding('CLAIM_CONTRADICTED', 'HIGH')] } }), 'cmp_injection_attempt'), 0, 'a contradiction is not an injection attempt');
});

test('an infinite count is refused, not scored (a weight times Infinity is a NaN probability)', () => {
  assert.throws(() => extractFeatures({ metadata: { signals: { dependencyCount: Infinity }, findings: [] } }), /meta_dependencies is not a finite number/);
});

test('hostile or malformed stage outputs never crash the extractor (fields of the wrong type count as nothing)', () => {
  const fx = extractFeatures({ installEvidence: evidence({ processes: [proc({ argv: 'npm', exe: null })] }), claims: { statements: 'x', injectionSignals: 5 }, comparison: { unexplained: null, findings: 'x', contradicted: {} }, metadata: { signals: null, findings: null } });
  assert.equal(fx.values.length, 65);
  for (const v of fx.values) assert.ok(Number.isFinite(v));
});

// ---- rows keep names, so a reordering cannot corrupt old files ---------------------------------
test('vectorFromNamed refuses a row with missing or unknown feature names', () => {
  const byName = extractFeatures({}).byName;
  assert.deepEqual(vectorFromNamed(byName), extractFeatures({}).values);
  const { missing_install, ...short } = byName;
  assert.throws(() => vectorFromNamed(short), /missing \[missing_install\]/);
  assert.throws(() => vectorFromNamed({ ...byName, extra: 1 }), /unknown \[extra\]/);
});
