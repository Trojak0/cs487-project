// What the terminal shows at the end of a run: counts only. Rates, the confusion matrix and the miss analysis are
// the report's job (a later piece). This exists so a person can see at a glance whether the run is worth believing:
// how many could not run, and whether the misses cluster in packages with no install script.
import { printable } from '../cli/render.js';
import { CATEGORIES } from './types.js';

const STRATA = [
  ['declares-install-script', 'declares an install script'],
  ['no-install-script', 'no install script'],
  ['unknown', 'unknown'],
];
const emptyCounts = () => Object.fromEntries(CATEGORIES.map((c) => [c, 0]));
// An unknown category is could-not-run: dropping it would hide a row, and calling it a miss would invent one.
const cat = (c) => (typeof c === 'string' && CATEGORIES.includes(c) ? c : 'could-not-run');
const stratumOf = (d) => (d === true ? 'declares-install-script' : d === false ? 'no-install-script' : 'unknown');

/** @param {import('./types.js').EvalRow[]} rows */
export function summarizeRows(rows) {
  const byLabel = {};
  const missed = [];
  const couldNotRun = [];
  for (const r of rows) {
    const c = cat(r.category);
    const L = (byLabel[r.label] ??= { total: 0, counts: emptyCounts(), byStratum: Object.fromEntries(STRATA.map(([k]) => [k, { total: 0, counts: emptyCounts() }])) });
    const S = L.byStratum[stratumOf(r.declaresInstallScript)];
    L.total++; L.counts[c]++; S.total++; S.counts[c]++;
    if (c === 'missed' && r.label === 'malicious') missed.push(r.id);
    if (c === 'could-not-run') couldNotRun.push({ id: r.id, errorKind: r.errorKind ?? null, error: r.error ?? null });
  }
  return { total: rows.length, byLabel, missed, couldNotRun };
}

const countsLine = (c) => `detected ${c.detected}  flagged ${c.flagged}  missed ${c.missed}  could-not-run ${c['could-not-run']}`;

/** @returns {string[]} printable lines */
export function renderSummary(s) {
  if (s.total === 0) return ['no samples'];
  const out = [];
  for (const label of Object.keys(s.byLabel).sort()) {
    const L = s.byLabel[label];
    out.push(`${label.padEnd(10)} ${String(L.total).padStart(3)}  ${countsLine(L.counts)}`);
    for (const [k, name] of STRATA) {
      const S = L.byStratum[k];
      if (S.total > 0) out.push(`  ${name.padEnd(28)} ${String(S.total).padStart(3)}  ${countsLine(S.counts)}`);
    }
  }
  if (s.missed.length) out.push(`missed (malicious): ${s.missed.join(', ')}`);
  if (s.couldNotRun.length) out.push(`could not run: ${s.couldNotRun.map((x) => `${x.id} (${x.errorKind ?? '?'}${x.error ? `: ${x.error}` : ''})`).join(', ')}`);
  out.push('could-not-run is neither detected nor missed: it is left out of every rate.');
  return out.map(printable);
}
