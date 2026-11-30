// Build a one-dependency project from a harmless test fixture, for demos and recordings:
//   node scripts/demo-project.js <fixture> [dir]      prints the project directory
// Nothing is installed or run: the fixture is packed (npm pack, no scripts) into vendor/ and referenced from
// package.json. `taster check <dir>` is what then runs it, inside the sandbox. Same shape as scripts/live-check.js.
import { existsSync, mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { packFixture } from '../src/install/pack-fixture.js';

const REPO = fileURLToPath(new URL('../', import.meta.url));

/** @returns {string} the project directory */
export function demoProject(fixture, dir) {
  if (!/^[a-z0-9-]+$/.test(fixture ?? '') || !existsSync(join(REPO, 'test', 'fixtures', fixture, 'package.json'))) throw new Error(`no such fixture: ${fixture}`);
  const out = dir ? resolve(dir) : mkdtempSync(join(tmpdir(), `taster-demo-${fixture}-`));
  mkdirSync(join(out, 'vendor'), { recursive: true });
  const tgz = packFixture(join(REPO, 'test', 'fixtures', fixture), join(out, 'vendor'));
  writeFileSync(join(out, 'package.json'), JSON.stringify({ name: 'app', version: '1.0.0', dependencies: { dep: `file:vendor/${basename(tgz)}` } }));
  return out;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try { console.log(demoProject(process.argv[2], process.argv[3])); } catch (e) { console.error(e.message); process.exit(2); }
}
