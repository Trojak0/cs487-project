// The evaluation report. Pure: two results.json documents in, a structured report out, plus a markdown rendering.
//
// What it must not do is flatter us. So: (1) every rate comes with its interval, because 12 of 30 is not "40%" with
// any confidence; (2) there are always two headline lines per half, one over what ran and one over everything with
// could-not-run counted against us; (3) credit goes to a malicious sample only where the blamed package IS the sample,
// and a flag that blames only a dependency is its own number, by name; (4) on the benign half any flag is a false
// positive whoever is blamed, and a check that could not run is a "false FAILED". Every ambiguity goes against us.
//
// Every string from a row is package-controlled text: the markdown escapes it (see `md`).
import { printable } from '../cli/render.js';
import { summarizeRows } from './summary.js';
import { STAGES } from './types.js';

const RESULTS_VERSION = 2;
const FLAG = new Set(['BLOCKED', 'REVIEW']);

/** 95% Wilson score interval for k of n. Null for n = 0. Never outside [0, 1], never -0. */
export function wilson(k, n, z = 1.96) {
  if (!Number.isInteger(k) || !Number.isInteger(n) || k < 0 || k > n) throw new Error('wilson: k must be a whole number between 0 and n');
  if (n === 0) return null;
  const p = k / n;
  const d = 1 + (z * z) / n;
  const c = (p + (z * z) / (2 * n)) / d;
  const h = (z * Math.sqrt((p * (1 - p)) / n + (z * z) / (4 * n * n))) / d;
  return { low: Math.max(0, c - h), high: Math.min(1, c + h) };
}

/**
 * Does this pipeline reason blame the sample itself? The sample is installed as the one dependency `sample`.
 * The install stage names REAL package names (a comma-joined list); every other stage names the alias, sample@<version>.
 * Anything we cannot tie to the sample (lifecycle:unknown, null, a dependency) is not credited.
 */
export function blamesSample(reason, row) {
  const pkg = reason?.package;
  if (typeof pkg !== 'string') return false;
  if (reason.stage === 'install') return pkg.split(', ').includes(row?.name);
  return /^sample@/.test(pkg);
}

const flags = (row) => (Array.isArray(row.reasons) ? row.reasons : []).filter((r) => FLAG.has(r?.outcome));
const rate = (k, n) => ({ k, n, rate: n > 0 ? k / n : null, ci: wilson(k, n) });

// ---- validating the two inputs ------------------------------------------------------------------------------------
function checkDoc(slot, d) {
  if (!d || typeof d !== 'object') throw new Error(`the ${slot} results are missing or not a results.json`);
  if (d.version !== RESULTS_VERSION) throw new Error(`the ${slot} results have version ${String(d.version)}, expected ${RESULTS_VERSION}`);
  if (!Array.isArray(d.rows)) throw new Error(`the ${slot} results: rows is not a list`);
  if (d.rows.length === 0) throw new Error(`the ${slot} results have no rows`);
  const bad = d.rows.find((r) => r?.label !== slot);
  if (bad) throw new Error(`the ${slot} results hold a row labeled ${printable(String(bad?.label))}: wrong file for this half`);
  if (typeof d.tool?.commit !== 'string') throw new Error(`the ${slot} results do not say which tool commit made them`);
}

function provenance(m, b) {
  if (m.tool.commit !== b.tool.commit) throw new Error('the halves were made by different tool commits; run both with the same code');
  if (m.arm !== b.arm) throw new Error('the halves are different arms; a report mixes neither');
  if (m.featureVersion !== b.featureVersion) throw new Error('the halves have different featureVersion values');
  const warnings = [];
  for (const [slot, d] of [['malicious', m], ['benign', b]]) {
    // A missing flag is as bad as a dirty one: only a literal false is clean (every ambiguity goes against us).
    if (d.tool.dirty !== false) warnings.push(`the ${slot} half was run with uncommitted changes in the tool tree (or the file does not say), so its commit does not fully describe it`);
  }
  return {
    arm: m.arm, featureVersion: m.featureVersion, tool: { commit: m.tool.commit },
    malicious: { draw: m.draw ?? null, startedAt: m.startedAt ?? null },
    benign: { draw: b.draw ?? null, startedAt: b.startedAt ?? null },
    warnings,
  };
}

const asCaught = ({ k, ...rest }) => ({ caught: k, ...rest });

// ---- the malicious half ------------------------------------------------------------------------------------------
function maliciousHalf(rows) {
  const counts = { detected: 0, flagged: 0, missed: 0, couldNotRun: 0 };
  const credit = { detectedOwn: 0, flaggedOwn: 0, viaDependency: 0 };
  const viaDependency = [], missed = [], cnrRows = [], caughtRows = [];
  const byStage = Object.fromEntries(STAGES.map((s) => [s, { any: 0, only: 0 }]));
  const byKind = { ownFlag: 0, dependencyFlag: 0, nothing: 0 };

  for (const r of rows) {
    const own = flags(r).filter((x) => blamesSample(x, r));
    if (r.category === 'detected' || r.category === 'flagged') {
      counts[r.category]++;
      if (r.category === 'detected' && own.some((x) => x.outcome === 'BLOCKED')) credit.detectedOwn++;
      else if (own.length) credit.flaggedOwn++;
      else {
        credit.viaDependency++;
        const blamed = [...new Set(flags(r).flatMap((x) => (typeof x.package === 'string' ? (x.stage === 'install' ? x.package.split(', ') : [x.package]) : [])))];
        viaDependency.push({ id: r.id, outcome: r.outcome, blamed });
      }
      if (own.length) {
        const worst = own.find((x) => x.outcome === 'BLOCKED') ?? own[0];
        caughtRows.push({ id: r.id, outcome: r.outcome, stages: [...new Set(own.map((x) => x.stage))], why: worst.why ?? '' });
      }
      const stages = new Set(own.map((x) => x.stage));
      for (const s of STAGES) if (stages.has(s)) { byStage[s].any++; if (stages.size === 1) byStage[s].only++; }
    } else if (r.category === 'missed') {
      counts.missed++;
      missed.push({ id: r.id, declaresInstallScript: r.declaresInstallScript });
    } else {
      counts.couldNotRun++;
      const kind = own.length ? 'own-flag' : flags(r).length ? 'dependency-flag' : 'nothing';
      byKind[{ 'own-flag': 'ownFlag', 'dependency-flag': 'dependencyFlag', nothing: 'nothing' }[kind]]++;
      cnrRows.push({ id: r.id, kind, errorKind: r.errorKind ?? null, error: r.error ?? null });
    }
  }
  const caught = credit.detectedOwn + credit.flaggedOwn;
  return {
    total: rows.length, counts, credit, caught: caughtRows, viaDependency, missed, byStage,
    couldNotRun: { byKind, rows: cnrRows },
    headline: { ofRan: asCaught(rate(caught, rows.length - counts.couldNotRun)), ofAll: asCaught(rate(caught, rows.length)) },
    summary: summarizeRows(rows),
  };
}

// ---- the benign half ---------------------------------------------------------------------------------------------
function benignHalf(rows) {
  const counts = { cleanPass: 0, falseReview: 0, falseBlocked: 0, falseFailed: 0 };
  const falsePositives = [], falseFailed = [];
  for (const r of rows) {
    if (r.category === 'missed') counts.cleanPass++; // on this half, "PASS" is the right answer
    else if (r.category === 'flagged' || r.category === 'detected') {
      counts[r.category === 'flagged' ? 'falseReview' : 'falseBlocked']++;
      falsePositives.push({ id: r.id, outcome: r.outcome, reasons: flags(r).map((x) => ({ outcome: x.outcome, stage: x.stage, package: x.package ?? null, why: x.why })) });
    } else {
      counts.falseFailed++;
      falseFailed.push({ id: r.id, errorKind: r.errorKind ?? null, error: r.error ?? null });
    }
  }
  const flagged = counts.falseReview + counts.falseBlocked;
  const ran = rows.length - counts.falseFailed;
  const notClean = rows.length - counts.cleanPass;
  const a = rate(flagged, ran), b = rate(notClean, rows.length);
  return {
    total: rows.length, counts, falsePositives, falseFailed,
    headline: { flaggedOfRan: { flagged, n: a.n, rate: a.rate, ci: a.ci }, notCleanOfAll: { notClean, n: b.n, rate: b.rate, ci: b.ci } },
    summary: summarizeRows(rows),
  };
}

/** @param {{malicious: object, benign: object}} a  the two parsed results.json documents */
export function buildReport({ malicious, benign }) {
  checkDoc('malicious', malicious);
  checkDoc('benign', benign);
  return { provenance: provenance(malicious, benign), malicious: maliciousHalf(malicious.rows), benign: benignHalf(benign.rows) };
}

// ---- markdown ----------------------------------------------------------------------------------------------------
// Anything from a package goes through here: control characters become visible escapes, and the characters that
// would break a table cell, open a code span or inject HTML are replaced. A name cannot change the layout.
const md = (s) => printable(String(s ?? '')).replace(/\|/g, '¦').replace(/`/g, "'").replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/[\r\n]+/g, ' ');
const pct = (x) => `${(x * 100).toFixed(1)}%`;
const withCi = (r) => (r.rate === null ? 'n/a' : `${pct(r.rate)}, 95% CI ${pct(r.ci.low)} to ${pct(r.ci.high)}`);
const table = (head, rows) => [`| ${head.join(' | ')} |`, `| ${head.map(() => '---').join(' | ')} |`, ...rows.map((r) => `| ${r.map(md).join(' | ')} |`)];

export function renderReport(rep) {
  const p = rep.provenance, m = rep.malicious, b = rep.benign;
  const out = [];
  out.push('# TASTER evaluation report', '');
  out.push(`Arm \`${md(p.arm)}\`, tool commit \`${md(p.tool.commit.slice(0, 10))}\`, feature version \`${md(p.featureVersion)}\`.`);
  out.push(`Malicious draw seed \`${md(p.malicious.draw?.seed)}\` (started ${md(p.malicious.startedAt)}); benign draw seed \`${md(p.benign.draw?.seed)}\` (started ${md(p.benign.startedAt)}).`);
  for (const w of p.warnings) out.push('', `> Warning: ${md(w)}`);

  out.push('', `## Malicious half (${m.total} samples)`, '');
  out.push(`- Caught, of what ran: ${m.headline.ofRan.caught} of ${m.headline.ofRan.n} (${withCi(m.headline.ofRan)})`);
  out.push(`- Caught, of everything, could-not-run counted as not caught: ${m.headline.ofAll.caught} of all ${m.headline.ofAll.n} (${withCi(m.headline.ofAll)})`);
  out.push('', '"Caught" is detected (BLOCKED) or flagged (REVIEW) **and** the blamed package is the sample itself.', '');
  out.push(...table(['detected (own)', 'flagged (own)', 'flagged via a dependency', 'missed', 'could-not-run'], [[m.credit.detectedOwn, m.credit.flaggedOwn, m.credit.viaDependency, m.counts.missed, m.counts.couldNotRun]]));
  if (m.caught.length) {
    out.push('', '### Caught', '');
    out.push(...table(['sample', 'outcome', 'stage(s)', 'why'], m.caught.map((c) => [c.id, c.outcome, c.stages.join(', '), c.why])));
  }
  if (m.viaDependency.length) {
    out.push('', 'Flagged via a dependency (not counted as caught; the sample itself was not blamed):', '');
    for (const v of m.viaDependency) out.push(`- \`${md(v.id)}\` (${md(v.outcome)}), blamed: ${v.blamed.map(md).join(', ') || 'unknown'}`);
  }
  out.push('', '### By install script', '');
  const strata = m.summary.byLabel.malicious?.byStratum ?? {};
  out.push(...table(['stratum', 'n', 'detected', 'flagged', 'missed', 'could-not-run'], Object.entries(strata).filter(([, s]) => s.total > 0).map(([k, s]) => [k, s.total, s.counts.detected, s.counts.flagged, s.counts.missed, s.counts['could-not-run']])));
  out.push('', '### Which stage caught it (own flags only; "only" = no other stage also blamed the sample)', '');
  out.push(...table(['stage', 'any', 'only'], Object.entries(m.byStage).map(([s, v]) => [s, v.any, v.only])));
  if (m.missed.length) {
    out.push('', '### Missed', '');
    for (const x of m.missed) out.push(`- \`${md(x.id)}\` (${x.declaresInstallScript === true ? 'declares an install script' : x.declaresInstallScript === false ? 'no install script' : 'install script unknown'})`);
  }
  if (m.couldNotRun.rows.length) {
    out.push('', `### Could not run (${m.couldNotRun.rows.length})`, '');
    out.push(`Already flagged on the sample itself before it broke: ${m.couldNotRun.byKind.ownFlag}; flagged only on a dependency: ${m.couldNotRun.byKind.dependencyFlag}; nothing said: ${m.couldNotRun.byKind.nothing}.`, '');
    out.push(...table(['sample', 'said before it broke', 'where', 'why'], m.couldNotRun.rows.map((r) => [r.id, r.kind, r.errorKind ?? '', r.error ?? ''])));
  }

  out.push('', `## Benign half (${b.total} samples)`, '');
  out.push(`- Flagged (false positive), of what ran: ${b.headline.flaggedOfRan.flagged} of ${b.headline.flaggedOfRan.n} (${withCi(b.headline.flaggedOfRan)})`);
  out.push(`- Not a clean pass, of everything, false FAILED counted: ${b.headline.notCleanOfAll.notClean} of all ${b.headline.notCleanOfAll.n} (${withCi(b.headline.notCleanOfAll)})`);
  out.push('', ...table(['clean pass', 'false REVIEW', 'false BLOCKED', 'false FAILED'], [[b.counts.cleanPass, b.counts.falseReview, b.counts.falseBlocked, b.counts.falseFailed]]));
  out.push('', 'On this half any flag is a false positive, whoever is blamed. A "false FAILED" is a check that could not run on a good package: a user would have seen a failed check.');
  if (b.falsePositives.length) {
    out.push('', '### False positives', '');
    for (const f of b.falsePositives) {
      out.push(`- \`${md(f.id)}\` (${md(f.outcome)})`);
      for (const r of f.reasons) out.push(`  - ${md(r.outcome)} at ${md(r.stage)}${r.package ? ` (${md(r.package)})` : ''}: ${md(r.why)}`);
    }
  }
  if (b.falseFailed.length) {
    out.push('', '### False FAILED', '');
    out.push(...table(['sample', 'where', 'why'], b.falseFailed.map((r) => [r.id, r.errorKind ?? '', r.error ?? ''])));
  }

  out.push('', '## Limits', '');
  out.push('- The benign set is popular packages. They are well maintained, and the popular list is also the metadata stage\'s exact-match shield, so this false-positive rate is a lower bound for real projects.');
  out.push('- Intervals are Wilson 95% intervals. At this sample size they are wide, and that width is the honest statement.');
  out.push('- Every ambiguity goes against us: recall is an underestimate, the false-positive rate an overestimate.');
  out.push('- could-not-run is neither detected nor missed: it is left out of the "of what ran" rates and counted against us in the "of everything" ones.');
  return `${out.join('\n')}\n`;
}

export function parseReportArgs(argv) {
  const o = { malicious: undefined, benign: undefined, out: 'docs/eval-report.md' };
  for (const a of argv) {
    const m = /^--(malicious|benign|out)=(.*)$/.exec(a);
    if (!m) throw new Error(`unknown option ${a}`);
    o[m[1]] = m[2];
  }
  if (!o.malicious) throw new Error('--malicious=<results directory of the malicious half> is required');
  if (!o.benign) throw new Error('--benign=<results directory of the benign half> is required');
  if (!o.out) throw new Error('--out= must not be empty');
  return o;
}
