// Stage 2: metadata and typosquat checks (src/metadata). Pure functions, no sandbox, no network.
// Every manifest here is a made-up simulation: the names imitate real squats from history, the URLs are
// reserved (RFC 5737 192.0.2.x, `.invalid`), and nothing is installed or run.
import assert from 'node:assert/strict';
import test from 'node:test';
import { editDistance, findTyposquat, maxDistanceFor, visualSkeleton } from '../src/metadata/typosquat.js';
import { checkMetadata, printable } from '../src/metadata/metadata.js';
import { METADATA_SHAPE } from '../src/metadata/types.js';
import { POPULAR } from '../src/metadata/popular.js';

const rules = (report) => report.findings.map((f) => f.rule);
const finding = (report, rule) => report.findings.find((f) => f.rule === rule);

// --- the distance function itself ---

test('editDistance counts an adjacent swap as one edit (plain Levenshtein would say two)', () => {
  assert.equal(editDistance('electorn', 'electron'), 1);
  assert.equal(editDistance('lodash', 'lodash'), 0);
  assert.equal(editDistance('mongose', 'mongoose'), 1);
  assert.equal(editDistance('kitten', 'sitting'), 3);
  assert.equal(editDistance('abcdefgh', 'a', 2), 3, 'cap: anything over the cap reports cap + 1');
});

// --- typosquats from history (or in their exact style) ---

const SQUATS = [
  // [name, the popular name it imitates, technique]
  ['crossenv', 'cross-env', 'separator'],        // 2017 hacktask campaign: stole npm tokens in postinstall
  ['babelcli', 'babel-cli', 'separator'],        // same campaign
  ['nodesass', 'node-sass', 'separator'],        // same campaign
  ['gruntcli', 'grunt-cli', 'separator'],        // same campaign
  ['mongose', 'mongoose', 'omitted-letter'],     // same campaign
  ['jquery.js', 'jquery', 'affix'],              // same campaign
  ['http-proxy.js', 'http-proxy', 'affix'],      // same campaign
  ['nodemailer-js', 'nodemailer', 'affix'],      // same campaign
  ['noderequest', 'request', 'affix'],           // same campaign
  ['electorn', 'electron', 'swapped-letters'],   // 2018-era squat of electron
  ['loadsh', 'lodash', 'swapped-letters'],       // long-running lodash squat style
  ['discord.jss', 'discord.js', 'repeated-letter'],
  ['discordi.js', 'discord.js', 'inserted-letter'], // 2021 token stealer
  ['twilio-npm', 'twilio', 'affix'],             // 2020 reverse shell
  ['l0dash', 'lodash', 'homoglyph'],
  ['rnongoose', 'mongoose', 'homoglyph'],
  ['lodаsh', 'lodash', 'homoglyph'],             // the 'а' is Cyrillic U+0430
  ['Lodash', 'lodash', 'case-variant'],
  ['lodash-merge', 'lodash.merge', 'separator'],
  ['testing-library-react', '@testing-library/react', 'scope-flattened'],
  ['types-node', '@types/node', 'scope-flattened'],
  ['@typess/node', '@types/node', 'scope-lookalike'],
  ['@bable/core', '@babel/core', 'scope-lookalike'],
  ['@types-node/fs', '@types/fs', 'scope-lookalike'],
  ['@typescript_eslinter/eslint', '@typescript-eslint/eslint', 'scope-lookalike'], // 2022, real campaign
  ['jset', 'jest', 'swapped-letters'],           // short name: a swap still counts
  ['jesst', 'jest', 'repeated-letter'],          // short name: a doubled letter still counts
  ['crosss-envv', 'cross-env', 'edit-distance'], // 9+ letters: two slips allowed
];

for (const [name, target, technique] of SQUATS) {
  test(`typosquat: ${printable(name)} imitates ${target} (${technique})`, () => {
    const hit = findTyposquat(name);
    assert.ok(hit, `${printable(name)} should be flagged`);
    assert.equal(hit.target, target);
    assert.equal(hit.technique, technique);
  });
}

// --- legitimate names must NOT be flagged ---

const LEGIT = [
  // exact popular names, including ones that sit right next to another popular name
  'react', 'react-dom', 'lodash', 'chalk', 'preact', 'colors', 'color', 'http-proxy-agent', 'https-proxy-agent',
  'safe-buffer', 'safer-buffer', 'yaml', 'yamljs', 'js-yaml', 'uuid', 'node-uuid', 'bcryptjs', 'JSONStream',
  // Babel 6's real package: unscoped twin of @babel/core, but legitimate and still downloaded. It is in the
  // popular list for exactly that reason; without it, the scope-flattened rule would flag it.
  'babel-core',
  // derived names by the same authors: suffixes that ADD meaning are not on the padding list
  'lodash.merge', 'chalk-template', 'lodash-es',
  // anything inside a real organization's scope: only that organization can publish there
  '@babel/core', '@babel/c0re', '@types/whatever', '@vue/anything',
  // an unknown scope is its owner's namespace; nobody typing `lodash` lands on @someone/lodash
  '@someone/lodash',
  // real npm packages one or two edits from popular names (from npm's own dependency tree):
  // `read` is 2 edits from `react`; `nopt` is 2 from `next`; `ini` / `tar` / `ms` are short words
  'read', 'nopt', 'ini', 'tar', 'ms', 'chownr', 'proggy', 'minizlib', 'semver', 'socks',
  // one edit from a 4-letter popular name is another word, not a slip (glob -> blob, jest -> test)
  'blob', 'test', 'nest',
  // two-letter names: every swap is some other package
  'sm', 'sq',
];

for (const name of LEGIT) {
  test(`not a typosquat: ${name}`, () => {
    assert.equal(findTyposquat(name), null);
  });
}

test('no popular name is flagged as a typosquat of another', () => {
  // The list is the false-positive shield: an exact entry is never a squat. A regression here means the exact
  // match short-circuit was broken.
  const flagged = POPULAR.filter((n) => findTyposquat(n) !== null);
  assert.deepEqual(flagged, []);
});

test('distance tiers: short names get no free edits, 5-8 get one, 9+ get two', () => {
  // These exact boundaries are what the mutation check in the commit message broke on purpose.
  assert.equal(maxDistanceFor(4), 0);
  assert.equal(maxDistanceFor(5), 1);
  assert.equal(maxDistanceFor(8), 1);
  assert.equal(maxDistanceFor(9), 2);
  // Behavioural boundaries, independent of how the tiers are written:
  assert.equal(findTyposquat('read'), null, '2 edits from react (5 letters) must not count');
  assert.ok(findTyposquat('reactt'), '1 edit from react must count');
  assert.ok(findTyposquat('crosss-envv'), '2 edits from cross-env (9 letters) must count');
  assert.equal(findTyposquat('crosss-envvv'), null, '3 edits from cross-env must not count');
  assert.equal(findTyposquat('jext'), null, 'a substitution in a 4-letter name (jest) must not count');
});

test('visualSkeleton maps lookalike characters to the Latin letter they mimic', () => {
  assert.equal(visualSkeleton('l0dash'), 'lodash');
  assert.equal(visualSkeleton('rnongoose'), 'mongoose');
  assert.equal(visualSkeleton('ехpress'), 'express'); // Cyrillic е and х
  assert.equal(visualSkeleton('vvebpack'), 'webpack');
});

test('findTyposquat refuses non-strings and absurd lengths without throwing', () => {
  for (const v of [undefined, null, 42, {}, [], '', 'a'.repeat(5000)]) assert.equal(findTyposquat(v), null);
});
