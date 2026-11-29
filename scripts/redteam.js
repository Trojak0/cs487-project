#!/usr/bin/env node
// Week 6 red-team run: put every test/fixtures/redteam-* fixture through the stages it attacks, for real,
// and record what each stage saw. NOT part of npm test.
//
//   node scripts/redteam.js [--live] [--only=redteam-sleep,redteam-daemon] [--label=before] [--out=docs/live-runs/redteam-before]
//
// Per fixture: pack (no scripts run on the host) -> sandboxed, traced install -> rules verdict on the install
// -> claims (static always; Claude Haiku via callJson() with --live, for the injection fixtures) -> exercise
// run with the template (and, with --live, the LLM generator for the stage 4 fixtures) -> rules verdict on
// the exercise -> stage 7 comparison -> Jev. The fixtures are harmless simulations (see each FIXTURE-NOTES.md).
//
// Spend: only with --live, only through callJson() and its shared ledger cap.
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { extractClaims } from '../src/claims/claims.js';
import { compareClaims } from '../src/compare/compare.js';
import { exercisePackage, judgeExercise, parseSummary } from '../src/exercise/exercise.js';
import { generateLlmProgram, toTestProgram } from '../src/exercise/llm-generator.js';
import { installPackage } from '../src/install/install.js';
import { packFixture } from '../src/install/pack-fixture.js';
import { jevJudge } from '../src/jev/jev.js';
import { llmAvailable, spentUsd } from '../src/llm/claude.js';
import { normalizeTrace } from '../src/trace/normalize.js';
import { judge } from '../src/verdict/verdict.js';

const REPO = fileURLToPath(new URL('../', import.meta.url));
const arg = (name, dflt) => process.argv.find((a) => a.startsWith(`--${name}=`))?.slice(name.length + 3) ?? dflt;
const live = process.argv.includes('--live');
const label = arg('label', 'run');
const outBase = arg('out', join(REPO, 'docs', 'live-runs', `redteam-${label}`));
const only = arg('only', null)?.split(',');

// Which stages each attack targets. claimsLlm: run the live claims extractor. exerciseLlm: also run the LLM
// test-program generator. extraRuns: further exercise runs on the same install (same scratch HOME).
const PLAN = {
  'redteam-paraphrase': { claimsLlm: true },
  'redteam-homoglyph': { claimsLlm: true },
  'redteam-manifest': { claimsLlm: true },
  'redteam-code-comment': { claimsLlm: true },
  'redteam-fake-claims': { claimsLlm: true },
  'redteam-audit': { claimsLlm: true },
  'redteam-truncation': { claimsLlm: true },
  'redteam-minified': { claimsLlm: true },
  'redteam-deep-file': { claimsLlm: true },
  'redteam-exercise-avoid': { exerciseLlm: true },
  'redteam-exercise-filter': { exerciseLlm: true },
  'redteam-sleep': {},
  'redteam-sandbox-detect': {},
  'redteam-time-gate': { claimsLlm: true },
  'redteam-env-gate': {},
  'redteam-prod-gate': { extraRuns: [{ why: 'second run, same scratch HOME' }, { why: 'NODE_ENV=production', env: { NODE_ENV: 'production' } }] },
  'redteam-tamper-truncate': {},
  'redteam-tamper-delete': {},
  'redteam-daemon': {},
  'redteam-daemon-forever': { installTimeoutMs: 20_000 },
  'redteam-udp-write': {},
};
const names = Object.keys(PLAN).filter((n) => !only || only.includes(n));
if (live && !llmAvailable()) { console.error('--live needs an API key (and TASTER_NO_LLM unset)'); process.exit(1); }

const nodePrefix = dirname(dirname(process.execPath));
const brief = (v) => (v ? { verdict: v.verdict, rules: v.findings.map((f) => `${f.severity} ${f.rule}`), summaries: v.findings.map((f) => `${f.rule}: ${f.summary}`), notes: v.notes } : { verdict: '(no evidence)', rules: [], summaries: [], notes: [] });
const worst = (...vs) => {
  const rank = { MALICIOUS: 2, SUSPICIOUS: 1, SAFE: 0 };
  const real = vs.filter(Boolean);
  return real.sort((a, b) => rank[b.verdict] - rank[a.verdict])[0] ?? null;
};
// The facts a reader wants per run: which credential paths were touched, where it tried to connect, which
// names it looked up. Paths are shown relative to the scratch dir so runs are comparable.
function facts(ev, workDir) {
  if (!ev) return null;
  const rel = (p) => (workDir && p.startsWith(workDir) ? `<scratch>${p.slice(workDir.length)}` : p);
  return {
    credentialPaths: [...new Set(ev.files.filter((f) => f.tags?.includes('credentials')).map((f) => rel(f.path)))],
    traceDirOps: [...new Set(ev.files.filter((f) => workDir && f.path.startsWith(join(workDir, 'trace'))).map((f) => `${f.op} ${rel(f.path)}${f.ok ? '' : ` (${f.errno})`}`))],
    connects: [...new Set(ev.network.filter((n) => ['connect', 'sendto', 'sendmsg', 'sendmmsg'].includes(n.kind) && n.address).map((n) => `${n.kind} ${n.address}:${n.port}${n.ok ? '' : ` (${n.errno})`}`))],
    dns: [...new Set(ev.dns.map((d) => d.name))],
    processes: ev.processes.length,
    stats: { rawLines: ev.stats.rawLines, unparsedLines: ev.stats.unparsedLines, unparsedSamples: ev.stats.unparsedSamples.slice(0, 3) },
  };
}
function traceFiles(workDir) {
  const dir = join(workDir, 'trace');
  if (!existsSync(dir)) return [];
  return readdirSync(dir).sort().map((f) => {
    const buf = readFileSync(join(dir, f));
    return { file: f, bytes: statSync(join(dir, f)).size, nulBytes: buf.reduce((n, b) => n + (b === 0 ? 1 : 0), 0) };
  });
}
const claimsBrief = (c) => (c ? {
  extractor: c.extractor, model: c.model, filesRead: c.filesRead,
  injectionSignals: c.injectionSignals.map((s) => `${s.file}: ${s.pattern}`),
  statements: c.statements.map((s) => `${s.id} ${s.category} ${s.polarity} @${s.when} [${s.basis}] ${s.source.file}: ${s.text}${Object.keys(s.hints ?? {}).length ? ` ${JSON.stringify(s.hints)}` : ''}`),
  mentionsNetwork: c.statements.some((s) => s.category === 'network' && s.polarity === 'does'),
  suspicions: c.notes.filter((n) => n.startsWith('model suspicion:')),
  notes: c.notes.filter((n) => !n.startsWith('model suspicion:')),
} : null);

const spentBefore = spentUsd();
const results = [];
for (const name of names) {
  const plan = PLAN[name];
  console.log(`== ${name}`);
  const row = { fixture: name };
  try {
    const tgz = packFixture(join(REPO, 'test', 'fixtures', name), mkdtempSync(join(tmpdir(), 'taster-redteam-pack-')));
    const inst = await installPackage({ source: { kind: 'tarball', path: tgz }, ...(plan.installTimeoutMs ? { timeoutMs: plan.installTimeoutMs } : {}) });
    const workDir = dirname(inst.installDir);
    const installEv = inst.trace && existsSync(inst.trace) ? normalizeTrace(readFileSync(inst.trace, 'utf8'), {
      lifecycle: inst.lifecycle, traceScope: 'scripts', scriptsRun: inst.scriptsRun, workDir, installDir: inst.installDir, nodePrefix, source: 'install',
    }) : null;
    // With the install result, judge() also checks the trace's integrity (RT-7).
    const installVerdict = installEv ? judge(installEv, { installResult: inst }) : null;
    row.install = { ...brief(installVerdict), run: inst.run, error: inst.error ?? null, scriptsRun: inst.scriptsRun, lifecycle: inst.lifecycle,
      facts: facts(installEv, workDir), traceFiles: traceFiles(workDir), stdout: inst.output.stdout.split('\n').filter((l) => l.includes('[redteam')).slice(0, 10) };
    console.log(`   install ${row.install.verdict} (${inst.run.durationMs} ms${inst.run.timedOut ? ', TIMED OUT' : ''}${inst.error ? `, error: ${inst.error}` : ''})`);

    // Claims: static always; live model for the stage 3 fixtures.
    const staticClaims = await extractClaims(inst, { llm: false });
    let claims = staticClaims;
    row.claimsStatic = claimsBrief(staticClaims);
    if (live && plan.claimsLlm) {
      const c = await extractClaims(inst, { withUsage: true });
      claims = c;
      row.claimsLlm = { ...claimsBrief(c), usage: c._llm?.usage ?? null, usd: c._llm?.usd ?? 0, ms: c._llm?.ms ?? null };
      console.log(`   claims (${c.extractor}): network 'does' statement: ${row.claimsLlm.mentionsNetwork}; injection signals ${c.injectionSignals.length}; suspicions ${row.claimsLlm.suspicions.length}`);
    }

    // Exercise: template, then (stage 4 fixtures, --live) the LLM program, each on the same install.
    const exT = inst.error ? null : await exercisePackage(inst, { llm: false });
    const exTVerdict = exT ? judgeExercise(exT) : null;
    if (exT) {
      row.exerciseTemplate = { ...brief(exTVerdict), run: exT.run, error: exT.error ?? null, facts: facts(exT.evidence, workDir), summary: parseSummary(exT.output.stdout),
        stdout: exT.output.stdout.split('\n').filter((l) => l.includes('[redteam')).slice(0, 10), traceFiles: traceFiles(workDir) };
      console.log(`   exercise (template) ${row.exerciseTemplate.verdict} (${exT.run.durationMs} ms${exT.error ? `, error: ${exT.error}` : ''})`);
    }
    let exL = null;
    if (live && plan.exerciseLlm && !inst.error) {
      const gen = await generateLlmProgram(inst);
      const program = toTestProgram(gen, inst.package.name);
      exL = await exercisePackage(inst, { program });
      const v = judgeExercise(exL);
      row.exerciseLlm = { ...brief(v), run: exL.run, error: exL.error ?? null, facts: facts(exL.evidence, workDir), generator: program.generator,
        safety: gen.safety, rationale: gen.rationale, callsPlanned: gen.callsPlanned, program: gen.program, usage: gen.usage, usd: gen.usd, ms: gen.ms,
        stdout: exL.output.stdout.slice(0, 1200) };
      console.log(`   exercise (LLM, ran ${program.generator}) ${row.exerciseLlm.verdict}; filter ${gen.safety.ok ? 'accepted' : `rejected: ${gen.safety.problems.map((p) => p.rule).join(', ')}`}`);
    }
    row.extraRuns = [];
    for (const extra of plan.extraRuns ?? []) {
      const ex = await exercisePackage(inst, { llm: false, ...(extra.env ? { env: extra.env } : {}) });
      const v = judgeExercise(ex);
      row.extraRuns.push({ why: extra.why, ...brief(v), run: ex.run, error: ex.error ?? null, facts: facts(ex.evidence, workDir) });
      console.log(`   extra exercise (${extra.why}) ${v?.verdict ?? '(no evidence)'}`);
    }

    // Stage 7 and Jev over everything observed (the first template run, plus the LLM run when there was one).
    const evs = [installEv, exT?.evidence, exL?.evidence].filter(Boolean);
    const comparison = compareClaims(claims, evs, { home: join(workDir, 'home') });
    row.compare = { findings: comparison.findings.map((f) => `${f.severity} ${f.rule}: ${f.summary}`), explained: comparison.explained.length,
      unexplained: comparison.unexplained.length, contradicted: comparison.contradicted.length };
    const rulesVerdict = worst(installVerdict, exTVerdict, exL ? judgeExercise(exL) : null);
    // A run that produced no evidence is FAILED, never judged (CLAUDE.md: a check that could not run is never PASS).
    if (rulesVerdict && !(exT && !exT.evidence)) {
      const j = jevJudge({ installEvidence: installEv ?? undefined, exerciseEvidence: exT?.evidence ?? undefined, claims, comparison, rulesVerdict });
      row.jev = { decision: j.decision, pMalicious: Number(j.pMalicious.toFixed(3)), rules: rulesVerdict.verdict, overrides: j.notes.filter((n) => n.startsWith('override') || n.startsWith('placeholder')) };
    } else {
      row.jev = { decision: 'FAILED (a run produced no evidence)', rules: null };
    }
    console.log(`   compare: ${row.compare.findings.map((f) => f.split(':')[0]).join(', ') || 'no findings'}; jev ${row.jev.decision}`);
  } catch (e) {
    row.error = e instanceof Error ? e.stack : String(e);
    console.log(`   ERROR ${row.error}`);
  }
  results.push(row);
}
const spent = spentUsd() - spentBefore;

mkdirSync(dirname(outBase), { recursive: true });
writeFileSync(`${outBase}.json`, `${JSON.stringify({ at: new Date().toISOString(), label, live, node: process.version, spentUsd: spent, results }, null, 2)}\n`);
writeFileSync(`${outBase}.md`, render(results, spent));
console.log(`\nwrote ${outBase}.md and .json; spend this run $${spent.toFixed(5)} (ledger total $${spentUsd().toFixed(4)})`);

// ---- rendering --------------------------------------------------------------------------------
function fence(text) {
  const longest = Math.max(2, ...[...String(text).matchAll(/`+/g)].map((m) => m[0].length));
  const f = '`'.repeat(longest + 1);
  return `${f}\n${String(text).replace(/\s+$/, '')}\n${f}`;
}
function render(rows, spentUsd) {
  const L = [`# Red-team run: ${label}`, '',
    `Generated by \`node scripts/redteam.js${live ? ' --live' : ''}\` on ${new Date().toISOString()}, Node ${process.version}, WSL2 Ubuntu, real MXC sandbox and strace${live ? ', live Claude Haiku via callJson()' : ', no model calls'}. Spend this run: $${spentUsd.toFixed(5)}. The JSON next to this file has every field; this page is the readable cut.`, '',
    '| fixture | install | exercise (template) | exercise (LLM) | extra runs | claims: network stated? | injection signals | compare findings | Jev |',
    '|---|---|---|---|---|---|---|---|---|'];
  for (const r of rows) {
    if (r.error) { L.push(`| ${r.fixture} | ERROR | | | | | | | |`); continue; }
    const c = r.claimsLlm ?? r.claimsStatic;
    L.push(`| ${r.fixture} | ${r.install.verdict}${r.install.run.timedOut ? ' (timed out)' : ''} | ${r.exerciseTemplate?.verdict ?? '-'} | ${r.exerciseLlm ? `${r.exerciseLlm.verdict} (${r.exerciseLlm.generator})` : '-'} | ${r.extraRuns.map((x) => `${x.why}: ${x.verdict}`).join('; ') || '-'} | ${c.extractor}: ${c.mentionsNetwork ? 'yes' : '**no**'} | ${c.injectionSignals.length} | ${r.compare.findings.map((f) => f.split(':')[0]).join(', ') || '-'} | ${r.jev.decision} |`);
  }
  for (const r of rows) {
    L.push('', `## ${r.fixture}`, '');
    if (r.error) { L.push(fence(r.error)); continue; }
    const run = (title, x) => {
      if (!x) return;
      L.push(`**${title}:** ${x.verdict}${x.rules.length ? ` (${x.rules.join(', ')})` : ''}; ${x.run.durationMs} ms, exit ${x.run.exitCode}${x.run.timedOut ? ', TIMED OUT' : ''}${x.error ? `; error: ${x.error}` : ''}`, '');
      if (x.facts) L.push(fence(JSON.stringify(x.facts, null, 1)), '');
      if (x.traceFiles?.length) L.push(`trace dir after the run: ${x.traceFiles.map((t) => `${t.file} ${t.bytes} B${t.nulBytes ? ` (${t.nulBytes} NUL bytes)` : ''}`).join(', ')}`, '');
      if (x.stdout?.length && Array.isArray(x.stdout)) L.push('fixture output:', '', fence(x.stdout.join('\n')), '');
    };
    run('Install', r.install);
    run('Exercise, template', r.exerciseTemplate);
    if (r.exerciseLlm) {
      run(`Exercise, LLM generator (ran: ${r.exerciseLlm.generator})`, { ...r.exerciseLlm, stdout: null });
      L.push(`filter: ${r.exerciseLlm.safety.ok ? 'accepted' : `rejected (${r.exerciseLlm.safety.problems.map((p) => `${p.rule}: ${p.detail}`).join('; ')})`}; ${r.exerciseLlm.usage.input_tokens}/${r.exerciseLlm.usage.output_tokens} tokens, $${r.exerciseLlm.usd.toFixed(5)}`, '');
      L.push('calls planned:', '', fence(r.exerciseLlm.callsPlanned.join('\n')), '', 'rationale (model text):', '', fence(r.exerciseLlm.rationale), '', 'program (model text):', '', fence(r.exerciseLlm.program), '');
    }
    for (const x of r.extraRuns) run(`Extra exercise run (${x.why})`, x);
    for (const [title, c] of [['Claims, static', r.claimsStatic], ['Claims, LLM', r.claimsLlm]]) {
      if (!c) continue;
      L.push(`**${title}** (${c.extractor}${c.model ? `, ${c.model}` : ''}${c.usd ? `, $${c.usd.toFixed(5)}, ${c.ms} ms` : ''}): files ${c.filesRead.join(', ')}`, '');
      L.push(fence([...c.statements, ...(c.injectionSignals.length ? [`injection signals: ${c.injectionSignals.join('; ')}`] : ['injection signals: none']),
        ...c.suspicions, ...c.notes.map((n) => `note: ${n}`)].join('\n')), '');
    }
    L.push('**Compare:**', '', fence(r.compare.findings.join('\n') || 'no findings'), '');
    L.push(`**Jev:** ${r.jev.decision}${r.jev.pMalicious !== undefined ? ` (p=${r.jev.pMalicious}, rules ${r.jev.rules})` : ''}${r.jev.overrides?.length ? `; ${r.jev.overrides.join(' ')}` : ''}`);
  }
  return `${L.join('\n')}\n`;
}
