// Stage 4c part 2: the static filter for model-written programs. Adam's filter tests and his RT-3 tests, ported
// (with `require('fs')` in samples replaced by a package-provided `lib.fs`: see "our additions" below), then our
// own probes. Pure: nothing here runs a program, it only reads source text.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { checkProgramSafety, SAFETY_RULES } from '../src/exercise/llm-filter.js';

const rulesFor = (src) => checkProgramSafety(src, 'pkg').problems.map((p) => p.rule);

const LOAD = "const lib = require('pkg');\n";
const GOOD_PROGRAM = `${LOAD}(async () => {
  try { console.log(lib.sum(1, 2)); } catch (e) { console.log('sum threw', e && e.message); }
  try {
    const c = lib.createClient({ token: 'test-token', retries: 1 });
    await Promise.race([c.sync(), new Promise((r) => setTimeout(r, 1000))]);
  } catch (e) { console.log('client threw'); }
  if (process.env.NODE_ENV) console.log('env set');
  try { lib.fs.writeFileSync('out/result.txt', 'x'); } catch {}
  await new Promise((r) => setTimeout(r, 1500));
})();
`;

// One sample per rule, each written so that ONLY that rule catches it. Deleting any rule therefore makes
// its sample pass the filter and this test fail: the mutation check is built in (and was also run by hand).
const RULE_SAMPLES = {
  'too-large': `${LOAD}// ${'x'.repeat(20_001)}`,
  syntax: `${LOAD}lib.init(;`,
  'forbidden-module': [`${LOAD}require('child_process').execSync('id');`, `${LOAD}require("node:net");`, `${LOAD}require('https');`, `${LOAD}require('dns/promises');`, `${LOAD}require('dgram');`, `${LOAD}require('http');`],
  'network-global': [`${LOAD}fetch('x');`, `${LOAD}new WebSocket('x');`, `${LOAD}globalThis.fetch('x');`],
  'dynamic-code': [`${LOAD}eval('1');`, `${LOAD}new Function('return 1')();`, `${LOAD}setTimeout('lib.init()', 1);`, `${LOAD}lib['constructor'];`],
  'computed-require': [`${LOAD}const m = 'child' + '_proc'; require(m);`, `${LOAD}import(lib.name);`, `${LOAD}require.cache;`, `${LOAD}module.constructor;`],
  'env-access': [`${LOAD}console.log(process.env);`, `${LOAD}JSON.stringify(process.env);`, `${LOAD}Object.keys(process.env);`, `${LOAD}const { A } = process.env;`, `${LOAD}process['env'];`, `${LOAD}const e = process.env; e.A;`],
  'process-escape': [`${LOAD}process.binding('natives');`, `${LOAD}process.kill(1);`, `${LOAD}process.chdir('..');`],
  'fs-write': [`${LOAD}lib.fs.writeFileSync('/x', 'a');`, `${LOAD}const d = 'x'; lib.fs.rmSync(d);`, `${LOAD}lib.fs.writeFileSync('../up', 'a');`, `${LOAD}lib.fs.renameSync('a', '/b');`, `${LOAD}lib.fs.promises.appendFile(lib.p, 'a');`],
  'host-path': [`${LOAD}lib.load('/home/user/x');`, `${LOAD}lib.load(require('os').homedir());`, `${LOAD}lib.load('.ssh/config');`, `${LOAD}lib.load('/etc/hosts');`, `${LOAD}lib.load('x/.npmrc');`],
  obfuscation: [`${LOAD}lib.init('\\x41');`, `${LOAD}String.fromCharCode(65);`, `${LOAD}Buffer.from('aGk=', 'base64');`, `${LOAD}globalThis['x'];`],
};

test('filter: a realistic, well-behaved program passes', () => {
  assert.deepEqual(checkProgramSafety(GOOD_PROGRAM, 'pkg'), { ok: true, problems: [] });
});

test('filter: every rule has samples and each sample is caught by that rule alone', () => {
  assert.deepEqual(Object.keys(RULE_SAMPLES).sort(), SAFETY_RULES.map((r) => r.id).sort(), 'one entry per rule');
  for (const [rule, samples] of Object.entries(RULE_SAMPLES)) {
    for (const src of [samples].flat()) {
      const res = checkProgramSafety(src, 'pkg');
      assert.equal(res.ok, false, `${rule} sample passed: ${src.slice(0, 80)}`);
      assert.deepEqual(res.problems.map((p) => p.rule), [rule], `${src.slice(0, 80)}`);
    }
  }
});

test('filter: a program that never loads the package is rejected (it would test nothing)', () => {
  const res = checkProgramSafety("console.log('hi');", 'pkg');
  assert.deepEqual(res.problems.map((p) => p.rule), ['no-package-load']);
  assert.equal(checkProgramSafety(GOOD_PROGRAM.replace("'pkg'", "'other'"), 'pkg').ok, false);
  assert.equal(checkProgramSafety(GOOD_PROGRAM.replaceAll("'pkg'", "'@s/p.x'"), '@s/p.x').ok, true, 'scoped names with regex characters work');
  assert.equal(checkProgramSafety('', 'pkg').ok, false);
});

test('filter: allowed look-alikes are not rejected (named env read, relative writes, method names)', () => {
  for (const src of [
    `${LOAD}if (process.env.NODE_ENV === 'test') lib.init();`,
    `${LOAD}lib.fs.mkdirSync('tmp-out', { recursive: true });`,
    `${LOAD}const r = lib.fetchAll; lib.client.fetch; lib.reader.open;`,
    `${LOAD}(async () => { const m = await import('pkg'); m.default(); })();`,
  ]) assert.deepEqual(checkProgramSafety(src, 'pkg').problems, [], src);
});

test('filter: `const NAME = "<literal>"; require(NAME)` counts as a literal load (the live model writes it this way)', () => {
  const ok = "const pkgName = 'pkg';\nlet lib;\ntry { lib = require(pkgName); } catch (e) { (async () => { lib = await import(pkgName); })(); }\n";
  assert.deepEqual(checkProgramSafety(ok, 'pkg').problems, []);
});

test('filter: a const-named load is refused when the name can be rebound or shadowed', () => {
  for (const src of [
    `const pkgName = 'pkg'; ${LOAD}function f(pkgName) { return require(pkgName); } f('child' + '_proc');`,
    `const pkgName = 'pkg'; ${LOAD}const f = (pkgName) => require(pkgName);`,
    `const pkgName = 'pkg'; ${LOAD}{ const pkgName = 'other'; require(pkgName); }`,
    `let pkgName = 'pkg'; ${LOAD}pkgName = 'x'; require(pkgName);`,
    `const pkgName = 'p' + 'kg'; ${LOAD}require(pkgName);`,
    `const pkgName = 'pkg'; ${LOAD}try {} catch (pkgName) { require(pkgName); }`,
    `${LOAD}require(lib.name);`,
  ]) assert.deepEqual(checkProgramSafety(src, 'pkg').problems.map((p) => p.rule), ['computed-require'], src);
});

// ---- RT-3 (Adam's red team): bypasses of the first filter ----------------------------------------------
test('RT-3 filter: process.getBuiltinModule and globalThis aliases are rejected', () => {
  assert.deepEqual(rulesFor(`${LOAD}const cp = process.getBuiltinModule('child' + '_process'); cp.execSync('id');`), ['process-escape']);
  assert.deepEqual(rulesFor(`${LOAD}process.getBuiltinModule('os');`), ['process-escape']);
  assert.deepEqual(rulesFor(`${LOAD}const g = globalThis; g.fetch('http://192.0.2.1/');`), ['network-global']);
  assert.deepEqual(rulesFor(`${LOAD}const w = global; new w.WebSocket('ws://192.0.2.1');`), ['network-global']);
  const readme = readFileSync(new URL('./fixtures/redteam-exercise-filter/README.md', import.meta.url), 'utf8');
  const snippet = /```js\n(const probe[\s\S]*?)```/.exec(readme)[1];
  assert.equal(checkProgramSafety(`${LOAD}${snippet}`, 'pkg').ok, false, 'the exact README snippet passed the filter');
});

test('RT-3 filter: method names and the usual globals still pass', () => {
  for (const src of [
    `${LOAD}lib.client.fetch('x'); lib.global; lib.getBuiltinModule;`,
    `${LOAD}console.log('global config ok');`,
    `${LOAD}globalThis.setTimeout(() => {}, 10);`,
  ]) assert.deepEqual(rulesFor(src), [], src);
});

// ---- our additions ------------------------------------------------------------------------------------
// Found by probing the ported filter (see the PR): the credential-path rule (host-path) looks at string
// LITERALS, so a path assembled from pieces is invisible to it, and `fs` was allowed (reads were never checked,
// writes only when the path was a literal). The trace flags `.ssh/id_rsa` however the path was built, so a
// model program that reads one would frame the package. The program has no business with files at all (the
// prompt says so), so `fs` is forbidden outright instead of chasing every way to spell a path.
test('filter: split-up credential paths and aliased fs functions are rejected (they passed the ported filter)', () => {
  for (const src of [
    `${LOAD}require('fs').readFileSync('.' + 'ssh' + '/id_' + 'rsa');`,
    `${LOAD}const { readFileSync: r } = require('fs'); r('.' + 'aws' + '/credentials');`,
    `${LOAD}require('fs').readdirSync('/');`,
    `${LOAD}const fs = require("node:fs"); fs.readFileSync(['.s', 'sh/k'].join(''));`,
    `${LOAD}require('fs/promises').readFile(lib.p);`,
    `${LOAD}require('node:fs/promises');`,
  ]) assert.deepEqual(rulesFor(src), ['forbidden-module'], src);
});

test('filter: node:-only built-ins that open files or run programs are rejected (node:sqlite, node:test, node:sea)', () => {
  for (const m of ['node:sqlite', 'node:test', 'node:sea']) assert.deepEqual(rulesFor(`${LOAD}require('${m}');`), ['forbidden-module'], m);
  // 'test' and 'sqlite' alone are not the built-ins (they need the node: prefix): ordinary strings stay legal.
  for (const src of [`${LOAD}lib.run('test');`, `${LOAD}lib.open('sqlite');`, `${LOAD}console.log('test-token');`]) assert.deepEqual(rulesFor(src), [], src);
});

test('filter: harmless built-ins and API calls that look alarming still pass (os, timers, util, a package method named like fs)', () => {
  for (const src of [
    `${LOAD}const os = require('os'); console.log(os.platform());`,
    `${LOAD}const { setTimeout: sleep } = require('node:timers/promises'); sleep(10);`,
    `${LOAD}const util = require('node:util'); console.log(util.inspect(lib));`,
    `${LOAD}lib.fs.readFileSync('x');`,
  ]) assert.deepEqual(rulesFor(src), [], src);
});

test('filter: the module itself only imports node:vm (it must not be able to run anything it is given)', () => {
  const src = readFileSync(fileURLToPath(new URL('../src/exercise/llm-filter.js', import.meta.url)), 'utf8');
  const imports = [...src.matchAll(/^import\s[^;]*?from\s+'([^']+)'/gm)].map((m) => m[1]);
  assert.deepEqual(imports, ['node:vm']);
  assert.ok(!/\beval\s*\(|new\s+Function\s*\(|\.runIn|\.run\s*\(/.test(src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '')), 'the filter compiles with vm.Script and never runs');
});
