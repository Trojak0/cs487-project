// The benign draw: every install-script candidate (a census, there are only 17) plus a seeded draw from the rest.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { ALGORITHM, buildBenignDraw, selectBenign } from '../src/eval/select-benign.js';

const INTEGRITY = `sha512-${'A'.repeat(86)}==`;
const ok = (name, o = {}) => ({ status: 'ok', name, version: '1.0.0', integrity: INTEGRITY, declaresInstallScript: false, scripts: { preinstall: false, install: false, postinstall: false }, gypfile: false, deprecated: false, ...o });
const withScript = (name) => ok(name, { declaresInstallScript: true, scripts: { preinstall: false, install: true, postinstall: false } });
// 5 install-script packages (names out of order on purpose), 60 plain ones, and some that must never be drawn.
const fileOf = (candidates, o = {}) => ({ version: 1, registry: 'https://registry.npmjs.org', resolvedAt: '2026-11-30T00:00:00.000Z', namesSha256: 'f'.repeat(64), counts: {}, candidates, ...o });
const SCRIPTY = ['zeta', 'alpha', 'mid', 'beta', 'omega'];
const PLAIN = Array.from({ length: 60 }, (_, i) => `plain-${String(i).padStart(2, '0')}`);
const synthetic = () => fileOf([...SCRIPTY.map(withScript), ...PLAIN.map((n) => ok(n)), { status: 'not-found', name: 'gone' }, { status: 'unresolved', name: 'odd', reason: 'no sha512 integrity' }]);
const names = (rows) => rows.map((r) => r.name);

test('every install-script candidate is in, whatever the seed (a census), sorted by name, and first', () => {
  for (const seed of ['a', 'b', 'c']) {
    const rows = selectBenign(synthetic(), { seed, plain: 7 });
    assert.deepEqual(names(rows).slice(0, 5), ['alpha', 'beta', 'mid', 'omega', 'zeta'], seed);
  }
});

test('the plain part is exactly `plain` packages: no script, resolved, no repeats', () => {
  const rows = selectBenign(synthetic(), { seed: 's', plain: 13 });
  const plain = rows.slice(5);
  assert.equal(plain.length, 13);
  assert.equal(new Set(names(plain)).size, 13);
  for (const r of plain) assert.ok(PLAIN.includes(r.name), r.name);
  assert.equal(rows.length, 18);
});

test('not-found and unresolved names are never drawn', () => {
  const rows = selectBenign(synthetic(), { seed: 's', plain: 60 });
  assert.ok(!names(rows).includes('gone') && !names(rows).includes('odd'));
  assert.equal(rows.length, 65, 'all 60 plain + 5 census');
});

test('the same seed gives the same draw; another seed gives another plain set', () => {
  const a = selectBenign(synthetic(), { seed: 'one', plain: 13 });
  assert.deepEqual(selectBenign(synthetic(), { seed: 'one', plain: 13 }), a);
  assert.notDeepEqual(names(selectBenign(synthetic(), { seed: 'two', plain: 13 })), names(a));
});

test('the draw depends on the names and the seed, not on the order the file lists them', () => {
  const f = synthetic();
  const reversed = { ...f, candidates: [...f.candidates].reverse() };
  assert.deepEqual(selectBenign(reversed, { seed: 'one', plain: 13 }), selectBenign(f, { seed: 'one', plain: 13 }));
});

test('a gypfile package with no declared install script is in the plain pool (the census is "declares a script")', () => {
  const f = fileOf([withScript('s1'), ok('gyp-only', { gypfile: true }), ok('other')]);
  const rows = selectBenign(f, { seed: 's', plain: 2 });
  assert.deepEqual(rows.filter((r) => r.declaresInstallScript).map((r) => r.name), ['s1']);
  assert.equal(rows.find((r) => r.name === 'gyp-only').subtype, 'popular_no_script');
  assert.equal(rows.findIndex((r) => r.name === 's1'), 0);
});

test('asking for more plain packages than exist is an error, never a quietly smaller draw', () => {
  assert.throws(() => selectBenign(synthetic(), { seed: 's', plain: 61 }), /only 60/);
});

test('a candidates file that still holds an error is refused (it should never have been written)', () => {
  const f = synthetic();
  f.candidates.push({ status: 'error', name: 'flaky', reason: 'http 503' });
  assert.throws(() => selectBenign(f, { seed: 's', plain: 3 }), /error/);
});

test('a file of another version is refused', () => {
  assert.throws(() => selectBenign(synthetic() && { ...synthetic(), version: 2 }, { seed: 's', plain: 3 }), /version/);
});

test('deprecated packages are kept: they are real popular packages', () => {
  const f = fileOf([withScript('s1'), ...PLAIN.map((n) => ok(n, { deprecated: true }))]);
  assert.equal(selectBenign(f, { seed: 's', plain: 5 }).length, 6);
});

test('a row has what eval:run reads (id, name, version, label, subtype) and what fetch will check (integrity)', () => {
  const rows = selectBenign(synthetic(), { seed: 's', plain: 2 });
  assert.deepEqual(rows[0], { id: 'npm:alpha@1.0.0', ecosystem: 'npm', label: 'benign', subtype: 'popular_install_script', name: 'alpha', version: '1.0.0', integrity: INTEGRITY, declaresInstallScript: true, source: 'npm-popular' });
  const last = rows[rows.length - 1];
  assert.equal(last.label, 'benign');
  assert.equal(last.subtype, 'popular_no_script');
  assert.equal(last.declaresInstallScript, false);
});

test('the input file is not changed by drawing', () => {
  const f = synthetic();
  const before = JSON.stringify(f);
  selectBenign(f, { seed: 's', plain: 13 });
  assert.equal(JSON.stringify(f), before);
});

test('the draw file: algorithm, seed, quotas, samples; datasetCommit slot holds the names hash so eval:run ties runs to this exact list', () => {
  const f = synthetic();
  const d = buildBenignDraw(f, { seed: 'taster-benign-2026-11', plain: 13 });
  assert.equal(d.algorithm, ALGORITHM);
  assert.equal(d.seed, 'taster-benign-2026-11');
  assert.equal(d.datasetCommit, f.namesSha256);
  assert.equal(d.candidatesResolvedAt, f.resolvedAt);
  assert.equal(d.source, f.registry);
  assert.deepEqual(d.quotas, { popular_install_script: 5, popular_no_script: 13 });
  assert.deepEqual(d.samples, selectBenign(f, { seed: 'taster-benign-2026-11', plain: 13 }));
});

test('on the real committed candidates: all 17 install-script packages (gypfile ones included) plus 13 plain, 30 unique ids', () => {
  const real = JSON.parse(readFileSync(new URL('../datasets/benign-candidates.json', import.meta.url), 'utf8'));
  const rows = selectBenign(real, { seed: 'taster-benign-2026-11', plain: 13 });
  assert.equal(rows.length, 30);
  assert.equal(new Set(rows.map((r) => r.id)).size, 30);
  assert.equal(rows.filter((r) => r.declaresInstallScript).length, 17);
  for (const n of ['fsevents', 'node-sass', 'esbuild', 'sqlite3']) assert.ok(names(rows).includes(n), n);
});
