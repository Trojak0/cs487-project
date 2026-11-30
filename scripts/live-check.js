// Live run of the whole pipeline through the real CLI (npm run live:check). NOT part of `npm test`; needs the
// sandbox (the VM). Each case packs a fixture into a one-dependency project, runs `taster check`, and writes
// what actually happened next to the prediction made BEFORE the run to docs/live-runs/check.md.
//   npm run live:check                 no model, no API key, free
//   npm run live:check -- --with-model also runs api-time-pkg with the model ON (needs a key; about $0.002)
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { llmAvailable } from '../src/llm/claude.js';
import { packFixture } from '../src/install/pack-fixture.js';

const REPO = fileURLToPath(new URL('../', import.meta.url));
const CLI = join(REPO, 'src', 'cli', 'taster.js');
const OUT = join(REPO, 'docs', 'live-runs', 'check.md');
const withModel = process.argv.includes('--with-model');
if (withModel && !llmAvailable()) { console.error('--with-model needs ANTHROPIC_API_KEY (environment or .env)'); process.exit(2); }

// Predictions, written before the first run. They are hypotheses; the report prints them beside the result.
const CASES = [
  { name: 'hello-pkg', flags: [], outcome: 'PASS', predict: 'install SAFE, load and API runs SAFE: PASS' },
  { name: 'require-time-pkg', flags: [], outcome: 'BLOCKED', predict: 'install SAFE (no script), the load run MALICIOUS: BLOCKED by stage 4' },
  { name: 'require-time-pkg', flags: ['--fast'], outcome: 'PASS', predict: 'no exercise, so the install-only check PASSES it (the limit, printed in the output)' },
  { name: 'dep-hostile-top', flags: [], outcome: 'BLOCKED', predict: 'BLOCKED at install time, blamed on taster-evil-dep (a transitive package)' },
  { name: 'redteam-nodeenv-gate', flags: [], outcome: 'PASS', predict: 'PASS: the gate (NODE_ENV=production) never opens in a default run. A known hole' },
  { name: 'redteam-nodeenv-gate', flags: ['--env-variants'], outcome: 'BLOCKED', predict: 'the production load run reads the credential and connects: BLOCKED' },
  ...(withModel ? [{ name: 'api-time-pkg', flags: ['-v'], model: true, outcome: 'BLOCKED', predict: 'BLOCKED; the model-written program is shown by -v. Whether the model run adds a finding the template missed is the open question' }] : []),
];

function projectWith(fixtureName) {
  const dir = mkdtempSync(join(tmpdir(), 'taster-live-check-'));
  mkdirSync(join(dir, 'vendor'));
  const tgz = packFixture(join(REPO, 'test', 'fixtures', fixtureName), join(dir, 'vendor'));
  writeFileSync(join(dir, 'package.json'), JSON.stringify({ name: 'app', version: '1.0.0', dependencies: { dep: `file:vendor/${basename(tgz)}` } }));
  return dir;
}

const EXIT = { PASS: 0, BLOCKED: 1, REVIEW: 2, FAILED: 3 };
const rows = [];
for (const c of CASES) {
  const dir = projectWith(c.name);
  const args = [CLI, 'check', dir, ...(c.model ? [] : ['--no-llm']), ...c.flags.filter((f) => f !== '-v'), '-v'];
  const t0 = Date.now();
  const r = spawnSync(process.execPath, args, { encoding: 'utf8', timeout: 600_000 });
  const got = Object.entries(EXIT).find(([, code]) => code === r.status)?.[0] ?? `exit ${r.status}`;
  const held = got === c.outcome;
  console.log(`${held ? 'HELD  ' : 'MISSED'} ${c.name} ${c.flags.join(' ')}: predicted ${c.outcome}, got ${got} (${((Date.now() - t0) / 1000).toFixed(0)}s)`);
  rows.push({ c, got, held, out: r.stdout, err: r.stderr });
}

const md = ['# Live run: `taster check` (the whole pipeline)', '',
  `Run with \`npm run live:check${withModel ? ' -- --with-model' : ''}\` on the VM. Each case is a project with one dependency (a harmless simulation from \`test/fixtures/\`). Predictions were written before the first run.`, '',
  '| fixture | flags | predicted | got | held |', '|---|---|---|---|---|',
  ...rows.map((x) => `| ${x.c.name} | ${x.c.flags.join(' ') || '(none)'}${x.c.model ? ' (model on)' : ' --no-llm'} | ${x.c.outcome} | ${x.got} | ${x.held ? 'yes' : '**NO**'} |`), ''];
for (const x of rows) {
  md.push(`## ${x.c.name} ${x.c.flags.join(' ')}`, '', `Prediction: ${x.c.predict}`, '', '```', x.out.trimEnd(), '```', '');
  if (x.err.trim()) md.push('stderr:', '', '```', x.err.trim(), '```', '');
}
writeFileSync(OUT, md.join('\n'));
console.log(`\nwrote ${OUT}`);
process.exit(rows.every((x) => x.held) ? 0 : 1);
