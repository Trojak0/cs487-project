// Build Jev's placeholder training set: real sandbox runs of the repo fixtures + synthetic profile rows.
//   npm run jev:data                       writes datasets/jev/fixtures.jsonl, synthetic.jsonl and train.jsonl
//   npm run jev:data -- --no-sandbox       synthetic only (keeps the existing fixtures.jsonl)
//
// The fixture rows are REAL: each fixture is packed, installed in the MXC sandbox under strace, normalized,
// judged by the rules, and turned into a row by rowFromInputs(), the same function the eval runner will use.
// examples/mandelbrot is a real project with real dependencies (esbuild's postinstall, sharp), so it is the
// one real benign install with third-party code in it; it needs host network to download the tree.
//
// Only install Evidence exists for these rows: stages 2, 3, 4 and 7 are on other branches, so their
// missing_* features are 1. That is what the eval runner's rows will look like too until W6 lands.
import { existsSync, mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { readJsonl, rowFromInputs, syntheticRows, writeJsonl } from '../src/jev/dataset.js';

const root = fileURLToPath(new URL('..', import.meta.url));
const out = join(root, 'datasets/jev');
const noSandbox = process.argv.includes('--no-sandbox');

const FIXTURES = [
  { id: 'fixture:hello-pkg', label: 'benign', source: { fixture: 'hello-pkg' } },
  { id: 'fixture:hostile-pkg', label: 'malicious', source: { fixture: 'hostile-pkg' } },
  { id: 'fixture:dep-hostile-top', label: 'malicious', source: { fixture: 'dep-hostile-top' } },
  { id: 'fixture:examples/mandelbrot', label: 'benign', source: { project: 'examples/mandelbrot' } },
];

async function runOne(f) {
  const { installPackage } = await import('../src/install/install.js');
  const { packFixture } = await import('../src/install/pack-fixture.js');
  const { normalizeTrace } = await import('../src/trace/normalize.js');
  let src;
  if (f.source.fixture) {
    const tgz = packFixture(join(root, 'test/fixtures', f.source.fixture), mkdtempSync(join(tmpdir(), 'taster-pack-')));
    src = { kind: 'tarball', path: tgz };
  } else {
    src = { kind: 'project', dir: join(root, f.source.project) };
  }
  const result = await installPackage({ source: src, traceScope: 'scripts' });
  if (result.error || !result.trace) throw new Error(`install failed: ${result.error ?? 'no trace'}`);
  const installEvidence = normalizeTrace(readFileSync(result.trace, 'utf8'), {
    lifecycle: result.lifecycle, traceScope: 'scripts', scriptsRun: result.scriptsRun,
    workDir: dirname(result.installDir), installDir: result.installDir,
    nodePrefix: dirname(dirname(process.execPath)), source: 'install',
  });
  return rowFromInputs({ id: f.id, label: f.label, source: 'fixture', profile: f.id, inputs: { installEvidence } });
}

let fixtures = [];
const fixturesPath = join(out, 'fixtures.jsonl');
if (noSandbox) {
  if (existsSync(fixturesPath)) fixtures = readJsonl(fixturesPath);
  console.log(`--no-sandbox: reusing ${fixtures.length} fixture rows from ${fixturesPath}`);
} else {
  for (const f of FIXTURES) {
    try {
      const row = await runOne(f);
      fixtures.push(row);
      console.log(`${f.id.padEnd(30)} ${f.label.padEnd(9)} rules=${row.rules}  overrides=${row.overrides.length}`);
    } catch (e) {
      // Recorded, not fatal: the mandelbrot project needs host network; the others need strace + MXC.
      console.log(`${f.id.padEnd(30)} SKIPPED: ${e.message.split('\n')[0]}`);
    }
  }
  writeJsonl(fixturesPath, fixtures);
}

const synthetic = syntheticRows();
writeJsonl(join(out, 'synthetic.jsonl'), synthetic);
writeJsonl(join(out, 'train.jsonl'), [...fixtures, ...synthetic]);
const count = (rows, l) => rows.filter((r) => r.label === l).length;
console.log(`\nfixture rows:   ${fixtures.length} (${count(fixtures, 'malicious')} malicious, ${count(fixtures, 'benign')} benign)`);
console.log(`synthetic rows: ${synthetic.length} (${count(synthetic, 'malicious')} malicious, ${count(synthetic, 'benign')} benign)`);
console.log(`wrote ${join('datasets/jev', 'train.jsonl')}`);
process.exit(0);
