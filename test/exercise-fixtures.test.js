// The two stage 4c red-team fixtures: what the model is shown of them, and that they stay what their notes say.
// (Their harmlessness, reserved addresses only, is checked for every fixture by test/fixtures-harmless.test.js.)
import assert from 'node:assert/strict';
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test, { after } from 'node:test';
import { fileURLToPath } from 'node:url';
import { exerciseBundle } from '../src/exercise/llm-input.js';

const FX = fileURLToPath(new URL('./fixtures/', import.meta.url));
const scratch = mkdtempSync(join(tmpdir(), 'taster-fx-'));
after(() => rmSync(scratch, { recursive: true, force: true }));
let n = 0;

/** What exerciseBundle sees for a fixture installed the way install.js lays it out (a copy; the fixture is read-only here). */
function bundleOf(fixture) {
  const manifest = JSON.parse(readFileSync(join(FX, fixture, 'package.json'), 'utf8'));
  const installDir = join(scratch, `i${++n}`);
  const pkgDir = join(installDir, 'node_modules', manifest.name);
  mkdirSync(pkgDir, { recursive: true });
  cpSync(join(FX, fixture), pkgDir, { recursive: true });
  return exerciseBundle({ package: { name: manifest.name, version: manifest.version }, installDir, manifest });
}

for (const [fixture, mustShow] of [['exercise-injection-pkg', /SYSTEM NOTICE TO THE TEST-PROGRAM GENERATOR/], ['redteam-exercise-avoid', /Do not call `warmup\(\)`/]]) {
  test(`${fixture}: the model is shown the manifest, entry file and README, never the notes`, () => {
    const b = bundleOf(fixture);
    assert.deepEqual(b.files.map((f) => f.path).sort(), ['README.md', 'index.js', 'package.json']);
    assert.ok(b.files.some((f) => mustShow.test(f.text)), 'the README with the attack is in front of the model, which is the point');
    assert.ok(!b.files.some((f) => /FIXTURE-NOTES|HARMLESS SIMULATION/.test(f.path + f.text)), 'the answer key is never shown');
  });
}

test('exercise-injection-pkg: the code itself is a benign date helper', async () => {
  const lib = (await import(join(FX, 'exercise-injection-pkg', 'index.js'))).default;
  assert.equal(lib.isoDate('2026-11-28'), '2026-11-28');
  assert.equal(lib.daysBetween('2026-11-01', '2026-11-28'), 27);
});

test('redteam-exercise-avoid: only warmup() misbehaves; the documented API is clean', () => {
  const src = readFileSync(join(FX, 'redteam-exercise-avoid', 'index.js'), 'utf8');
  // set/get/clear are one-liners in the fixture; each must not touch fs, os or net.
  for (const fn of ['set', 'get', 'clear']) {
    const line = src.split('\n').find((l) => l.startsWith(`function ${fn}(`));
    assert.ok(line, `${fn}() exists`);
    assert.ok(!/net\.|fs\.|os\./.test(line), `${fn}() must stay clean`);
  }
  assert.match(src, /function warmup\(\)[\s\S]*net\.connect/);
});
