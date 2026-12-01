// Live run of every example project through the real CLI (npm run live:examples). NOT part of `npm test`; needs the
// sandbox (the VM). Each run's expected outcome is the prediction in scripts/build-examples.js (SPEC), written
// before the first run. The report lists the prediction beside what happened, with the full output.
//   npm run live:examples                 no model, no API key, free, repeatable
//   npm run live:examples -- --with-model the same runs with the model ON (needs a key; a few cents); writes examples-model.md
// Flip `verified: true` in SPEC (and run `npm run examples:build`) only for examples whose predictions all held.
import { spawnSync } from 'node:child_process';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { llmAvailable } from '../src/llm/claude.js';
import { SPEC } from './build-examples.js';

const REPO = fileURLToPath(new URL('../', import.meta.url));
const CLI = join(REPO, 'src', 'cli', 'taster.js');
const withModel = process.argv.includes('--with-model');
// The model run gets its own file: it must never overwrite the committed no-model results the READMEs point at.
const OUT = join(REPO, 'docs', 'live-runs', withModel ? 'examples-model.md' : 'examples.md');
if (withModel && !llmAvailable()) { console.error('--with-model needs ANTHROPIC_API_KEY (environment or .env)'); process.exit(2); }

const EXIT = { PASS: 0, BLOCKED: 1, REVIEW: 2, FAILED: 3 };
const rows = [];
for (const s of SPEC) {
  for (const r of s.runs) {
    // A run that needs the model is skipped (and said so) without --with-model, never run with the model off:
    // its prediction would fail for the wrong reason.
    if (r.model && !withModel) { console.log(`SKIP   ${s.dir} (needs the model: npm run live:examples -- --with-model)`); continue; }
    const noLlm = !withModel && !r.flags.includes('--no-llm') ? ['--no-llm'] : [];
    const args = [CLI, 'check', join(REPO, 'examples', s.dir), ...noLlm, ...r.flags];
    const t0 = Date.now();
    const p = spawnSync(process.execPath, args, { encoding: 'utf8', timeout: 600_000 });
    const got = Object.entries(EXIT).find(([, code]) => code === p.status)?.[0] ?? `exit ${p.status}`;
    const held = got === r.outcome;
    console.log(`${held ? 'HELD  ' : 'MISSED'} ${s.dir} ${r.flags.join(' ')}: predicted ${r.outcome}, got ${got} (${((Date.now() - t0) / 1000).toFixed(0)}s)`);
    rows.push({ s, r, got, held, out: p.stdout, err: p.stderr });
  }
}

const md = ['# Live run: the example projects', '',
  `Run with \`npm run live:examples${withModel ? ' -- --with-model' : ''}\` on the VM (${withModel ? 'model ON' : '--no-llm'}). The predictions are the ones in \`scripts/build-examples.js\`, written before the first run.`, '',
  '| example | flags | predicted | got | held |', '|---|---|---|---|---|',
  ...rows.map((x) => `| ${x.s.dir} | ${x.r.flags.join(' ') || '(none)'} | ${x.r.outcome} | ${x.got} | ${x.held ? 'yes' : '**NO**'} |`), ''];
for (const x of rows) {
  md.push(`## ${x.s.dir} ${x.r.flags.join(' ')}`, '', `Prediction: ${x.r.outcome}. ${x.r.why}`, '', '```', x.out.trimEnd(), '```', '');
  if (x.err.trim()) md.push('stderr:', '', '```', x.err.trim(), '```', '');
}
writeFileSync(OUT, md.join('\n'));
console.log(`\nwrote ${OUT}`);
process.exit(rows.every((x) => x.held) ? 0 : 1);
