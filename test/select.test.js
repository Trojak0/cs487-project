// The sample draw must be reproducible and must not depend on how git happens to order its listing.
// Run with: npm test
import assert from 'node:assert/strict';
import test from 'node:test';
import { packageNameFromDir, parseCandidates, selectSamples } from '../src/eval/select.js';

const oid = (n) => String(n).padStart(40, '0');
const line = (kind, dir, ver, n) => `100644 blob ${oid(n)}\tsamples/npm/${kind}/${dir}/${ver}/2025-01-01-${dir}-v${ver}.zip`;

// 40 malicious names (some with several versions), 12 compromised names.
const TREE = [];
let n = 1;
for (let i = 0; i < 40; i++) for (const v of i % 3 === 0 ? ['1.0.0', '1.0.1', '2.0.0'] : ['1.0.0']) TREE.push(line('malicious_intent', `evil-${i}`, v, n++));
for (let i = 0; i < 12; i++) TREE.push(line('compromised_lib', `hijacked-${i}`, '3.1.4', n++));
const OPTS = { seed: 'seed-a', quotas: { malicious_intent: 8, compromised_lib: 3 } };
const ids = (rows) => rows.map((r) => r.id);

test('same input and seed give the same draw', () => {
  assert.deepEqual(selectSamples(TREE, OPTS), selectSamples(TREE, OPTS));
});

test('the draw does not depend on the order of the listing', () => {
  const shuffled = [...TREE].reverse();
  assert.deepEqual(ids(selectSamples(shuffled, OPTS)), ids(selectSamples(TREE, OPTS)));
});

test('a different seed gives a different draw', () => {
  assert.notDeepEqual(ids(selectSamples(TREE, { ...OPTS, seed: 'seed-b' })), ids(selectSamples(TREE, OPTS)));
});

test('quotas are met per subtype, with one sample per package name', () => {
  const rows = selectSamples(TREE, OPTS);
  assert.equal(rows.filter((r) => r.subtype === 'malicious_intent').length, 8);
  assert.equal(rows.filter((r) => r.subtype === 'compromised_lib').length, 3);
  assert.equal(new Set(rows.map((r) => r.name)).size, rows.length);
});

test('rows carry what the fetcher needs, and are all labeled malicious', () => {
  for (const r of selectSamples(TREE, OPTS)) {
    assert.equal(r.label, 'malicious');
    assert.equal(r.source, 'datadog');
    assert.match(r.zipPath, /^samples\/npm\/.*\.zip$/);
    assert.match(r.gitBlob, /^0+\d+$/);
  }
});

test('only npm sample zips are candidates', () => {
  const noise = [
    `100644 blob ${oid(900)}\tsamples/pypi/malicious_intent/x/1.0.0/x.zip`,
    `100644 blob ${oid(901)}\tsamples/npm/manifest.json`,
    `100644 blob ${oid(902)}\tsamples/npm/malicious_intent/x/1.0.0/notes.txt`,
    `040000 tree ${oid(903)}\tsamples/npm`,
    'garbage line',
  ];
  assert.equal(parseCandidates(noise).length, 0);
});

test('scoped package directory names become real package names', () => {
  assert.equal(packageNameFromDir('@accordproject@concerto-types'), '@accordproject/concerto-types');
  assert.equal(packageNameFromDir('plain-name'), 'plain-name');
});

test('asking for more packages than exist is an error, not a short sample', () => {
  assert.throws(() => selectSamples(TREE, { seed: 's', quotas: { compromised_lib: 50 } }), /only 12 compromised_lib/);
});
