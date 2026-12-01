// The default `taster check` output: a short summary in plain language. `-v` prints the full report (render.js).
//
// Two rules keep this honest:
//  1. Nothing that changed the outcome is hidden. Every BLOCKED / REVIEW / FAILED reason becomes a block here,
//     with its findings. A finding with no plain sentence of its own falls back to its existing summary.
//     Only detail that did NOT change the outcome (LOW findings, clean packages, the table) moves to -v.
//  2. Everything that comes from a package (names, paths, finding text) is attacker-controlled, so it goes through
//     `printable` and is clipped. A package name is only ever put in a command to copy if it is a plain npm name.

import { printable } from './printable.js';

export const STEPS = [
  { id: 'install', label: 'Installing the dependency tree in the sandbox (no network)' },
  { id: 'metadata', label: 'Checking package metadata (typosquats, odd sources)' },
  { id: 'claims', label: 'Reading what each package says it does' },
  { id: 'exercise', label: 'Running each direct dependency in the sandbox', slow: true },
  { id: 'compare', label: 'Comparing what packages claim with what they did' },
  { id: 'judge', label: 'Judging the evidence' },
];

/** The steps this run will go through: --fast skips the exercise step, and the counter must say so. */
export function stepsFor({ fast = false } = {}) {
  return STEPS.filter((s) => !(fast && s.id === 'exercise'));
}

/** `[n/total] label` for a step, or null when the step is not in this run's plan. Only the slow step gets a heads-up. */
export function stepLine(id, { fast = false } = {}) {
  const plan = stepsFor({ fast });
  const i = plan.findIndex((s) => s.id === id);
  if (i < 0) return null;
  const s = plan[i];
  return `[${i + 1}/${plan.length}] ${s.label}${s.slow ? '   <- the slow step, it can sit here a while' : ''}`;
}

/** One line saying whether the API key / model is used, and what leaves the machine. */
export function modelLine(decision, { model, asked } = {}) {
  if (decision?.use) return `Model: ON (${printable(model ?? '')}). Package files (README, manifest, entry points) are sent to the API; pass --no-llm to keep everything on this machine.`;
  const why = asked ? '--no-llm' : printable(decision?.why ?? 'off');
  return `Model: off (${why}). Nothing is sent anywhere.`;
}

const clip = (s, n) => (s.length > n ? `${s.slice(0, n - 3)}...` : s);
/** Escape, show the scratch HOME as ~, and clip. */
const safe = (s, n = 220) => clip(printable(String(s ?? '').replace(/\/tmp\/taster-[^/\s]*\/home(?=\/|\s|$)/g, '~')), n);

/** One finding as one plain sentence. Unknown rules keep their own summary: a finding is never dropped for lack of a translation. */
export function plainFinding(f) {
  const sum = String(f?.summary ?? '');
  let m;
  if (f?.rule === 'CRED_ACCESS') {
    if ((m = /^Accessed credential files \((\d+) succeeded, \d+ blocked\): (.*)$/s.exec(sum)) && Number(m[1]) > 0) return safe(`read credential files: ${m[2]}`);
    if ((m = /^Tried to access credential files \(all blocked\): (.*)$/s.exec(sum))) return safe(`tried to read credential files: ${m[1]}`);
  } else if (f?.rule === 'PERSISTENCE_WRITE') {
    if ((m = /^Tried to modify startup or persistence files: (.*)$/s.exec(sum))) return safe(`tried to change a startup file: ${m[1]}`);
  } else if (f?.rule === 'EXFIL_PATTERN') {
    return 'touched credential files and also tried to send something out (the pattern of stealing a secret)';
  } else if (f?.rule === 'DNS_LOOKUP') {
    if ((m = /^Looked up names: (.*)$/s.exec(sum))) return safe(`tried to look up names: ${m[1]}`);
  } else if (f?.rule === 'NETWORK_OUT') {
    // "(failed)" is the sandbox saying no; the package still tried, which is what we report.
    if ((m = /^Tried to reach the network: (.*)$/s.exec(sum))) return safe(`tried to connect out: ${m[1].replace(/\(failed\)/g, '(blocked by the sandbox)')}`);
  }
  return safe(sum);
}

const minor = (f) => f.severity === 'LOW' || f.severity === 'INFO';
const idOf = (p) => `${p.name}@${p.version}`;
const matches = (p, ref) => p.name === ref || idOf(p) === ref;
const SIMPLE_NAME = /^(@[A-Za-z0-9._~-]+\/)?[A-Za-z0-9._~-]+$/;
const bare = (ref) => String(ref).replace(/(?<=.)@[^@/]*$/, '');
const RANK = { PASS: 0, REVIEW: 1, FAILED: 2, BLOCKED: 3 };
/** An outcome we do not know is FAILED: a check we cannot read is never a pass. */
const known = (o) => (Object.hasOwn(RANK, o) ? o : 'FAILED');

function whereOf(stage, pkg) {
  if (stage === 'install') return pkg?.scriptsRan?.length ? `(its ${pkg.scriptsRan.map((s) => safe(s, 40)).join(' and ')} script)` : '(while installing)';
  if (stage === 'exercise') return '(when it is loaded or called)';
  if (stage === 'compare') return '(what it claims vs what it did)';
  if (stage === 'metadata') return '(its manifest)';
  return '';
}

function findingsFor(stage, pkg) {
  if (!pkg) return [];
  if (stage === 'install') return pkg.rules?.install?.findings ?? [];
  if (stage === 'exercise') return (pkg.exercise?.runs ?? []).filter((r) => r.verdict && r.verdict.verdict !== 'SAFE').flatMap((r) => r.verdict.findings ?? []);
  if (stage === 'compare') return pkg.comparison?.findings ?? [];
  if (stage === 'metadata') return pkg.metadata?.findings ?? [];
  return [];
}

/** The structure the renderer prints, so the logic is testable apart from the words. */
export function summarize(report) {
  const pkgs = report.packages ?? [];
  const blocks = [];
  const seen = new Set();
  const culpritPkgs = new Set();
  for (const r of report.reasons ?? []) {
    if (!r || r.outcome === 'PASS') continue;
    const pkg = r.package ? pkgs.find((p) => matches(p, r.package)) : null;
    if (pkg) culpritPkgs.add(pkg);
    const id = pkg ? idOf(pkg) : r.package ?? null;
    const key = `${id}|${r.stage}|${r.outcome === 'FAILED'}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const idP = id == null ? null : safe(id, 100);
    if (id == null) { blocks.push({ id: null, ref: null, outcome: r.outcome, line: safe(r.why) }); continue; }
    if (r.outcome === 'FAILED') { blocks.push({ id: idP, ref: r.package, outcome: r.outcome, line: `${idP}  could not be fully checked: ${safe(r.why)}` }); continue; }
    if (r.stage === 'jev') { blocks.push({ id: idP, ref: r.package, outcome: r.outcome, line: `${idP}  the learned judge decided: ${safe(r.why)}` }); continue; }
    const all = findingsFor(r.stage, pkg);
    const main = all.filter((f) => !minor(f));
    const shown = main.length ? main : all;
    // The load run and the API run often catch the same thing; say it once.
    const bullets = [...new Set(shown.map(plainFinding))];
    if (!bullets.length) bullets.push(safe(r.why));            // never an empty block: the reason itself is the evidence we have
    blocks.push({ id: idP, ref: r.package, outcome: r.outcome, heading: whereOf(r.stage, pkg), bullets, minor: main.length ? all.length - main.length : 0 });
  }
  return { culprits: blocks, others: pkgs.length - culpritPkgs.size };
}

function coverage(report, { fast }) {
  const pkgs = report.packages ?? [];
  const n = report.install?.scriptsRun?.length ?? 0;
  const scripts = n ? `${n} install script${n === 1 ? '' : 's'} traced` : 'no install scripts ran';
  const head = `Checked ${report.install?.packages ?? pkgs.length} packages: ${scripts}`;
  if (fast) return `${head}. The exercise step was skipped (--fast).`;
  const direct = pkgs.filter((p) => p.direct);
  const ran = direct.filter((p) => !p.exercise?.skipped && p.exercise?.runs?.length && p.exercise.runs.every((r) => r.outcome?.ok !== false && !r.timedOut && !r.error));
  return `${head}, ${ran.length} of ${direct.length} direct dependencies loaded and run.`;
}

const pad = (a, b, c) => `${a.padEnd(9)}${b.padEnd(9)}${c}`;
const JEV_SHOWN = { ALLOW: 'ALLOW', MANUAL_REVIEW: 'REVIEW', BLOCK: 'BLOCK' };
const JEV_RANK = { ALLOW: 0, MANUAL_REVIEW: 1, BLOCK: 2 };
const JEV_AS_OUTCOME = { ALLOW: 'PASS', MANUAL_REVIEW: 'REVIEW', BLOCK: 'BLOCKED' };

/** TASTER (rules + sandbox runs, Jev left out), JEV (worst per-package decision) and VERDICT (what actually decides). */
export function opinionLines(report, { fast = false } = {}) {
  const outcome = known(report.outcome);
  const computed = (report.reasons ?? []).filter((r) => r.stage !== 'jev').reduce((o, r) => (RANK[r.outcome] > RANK[o] ? r.outcome : o), 'PASS');
  const taster = Object.hasOwn(RANK, report.outcome) ? computed : 'FAILED';   // an unreadable outcome must not leave TASTER saying PASS
  const tasterText = {
    PASS: fast ? 'nothing suspicious at install time' : 'nothing suspicious at install time or when loaded',
    BLOCKED: 'rules and sandbox runs: a dependency behaved maliciously',
    REVIEW: 'rules and sandbox runs: something needs a person to look at it',
    FAILED: 'the check could not complete',
  }[taster];

  const pkgs = report.packages ?? [];
  const jevErr = pkgs.some((p) => (p.stageErrors ?? []).some((e) => e.stage === 'jev'));
  const withJev = pkgs.filter((p) => p.jev && typeof p.jev === 'object' && JEV_SHOWN[p.jev.decision]);
  let jev;
  if (jevErr) jev = pad('JEV', 'ERROR', 'the learned judge failed (see -v)');
  else if (!withJev.length) jev = pad('JEV', '-', outcome === 'FAILED' ? 'not run on an incomplete check' : 'not run');
  else {
    const worst = withJev.reduce((w, p) => (JEV_RANK[p.jev.decision] > JEV_RANK[w.jev.decision] ? p : w));
    const d = worst.jev.decision;
    const advisory = worst.jev.advisory !== false;
    let text = advisory ? 'learned judge, advisory (does not decide)' : 'learned judge (trained: it decides)';
    if (advisory && outcome !== 'FAILED') {
      if (JEV_AS_OUTCOME[d] !== outcome) text += ': disagrees with TASTER, which decides';
      else if (d !== 'ALLOW') text += `: ${safe(idOf(worst), 100)}`;
    } else if (!advisory && d !== 'ALLOW') text += `: ${safe(idOf(worst), 100)}`;
    jev = pad('JEV', `${JEV_SHOWN[d]}${advisory ? '~' : ''}`, text);
  }

  const verdictText = {
    PASS: 'Safe to run: npm ci',
    BLOCKED: 'Do not install.',
    REVIEW: 'Read what is listed above before installing.',
    FAILED: 'This is NOT a pass: some of it could not be observed.',
  }[outcome] ?? '';
  return [pad('TASTER', taster, tasterText), jev, pad('VERDICT', outcome, verdictText)];
}

function nextLine(report, blocks) {
  const outcome = known(report.outcome);
  const first = (report.reasons ?? []).find((r) => r.outcome === outcome && r.package);
  const ref = first?.package ?? null;
  const name = ref ? bare(ref) : null;
  const plain = name && SIMPLE_NAME.test(name);
  if (outcome === 'BLOCKED') {
    if (plain && blocks.length === 1) return `Next: remove ${name} from the project (npm ls ${name} shows what pulls it in), then run taster check again.`;
    return 'Next: remove the package named above from the project, then run taster check again.';
  }
  if (outcome === 'REVIEW') return `Next: find out why ${plain ? name : 'the package named above'} does this (its README and source). If you can't explain it, don't install.`;
  if (outcome === 'FAILED') return `Next: run it again. If it fails the same way, treat ${ref ? safe(ref, 100) : 'the dependencies'} as unchecked and decide yourself (-v shows exactly why).`;
  return null;
}

/** The whole default output after the step lines, as lines (printable ASCII, no newlines). */
export function renderSummary(report, { fast = false } = {}) {
  const outcome = known(report.outcome);
  const s = summarize(report);
  const out = [coverage(report, { fast })];

  if (outcome === 'PASS') {
    const runs = report.install?.scriptsRun ?? [];
    for (const r of runs.slice(0, 5)) out.push(`  ${safe(r.package, 80)}'s ${safe(r.event, 40)} ran and did nothing suspicious: no credential files, no network, no startup files.`);
    if (runs.length > 5) out.push(`  (+${runs.length - 5} more install scripts, all clean; see -v)`);
  }

  if (s.culprits.length) out.push('');
  for (const b of s.culprits) {
    if (b.line) { out.push(b.line); continue; }
    out.push(`${b.id}  ${b.heading}`);
    for (const x of b.bullets) out.push(`  - ${x}`);
    if (b.minor) out.push(`  (+${b.minor} minor note${b.minor === 1 ? '' : 's'}, see -v)`);
  }
  if (s.culprits.length && outcome !== 'FAILED' && s.others > 0) out.push(`The other ${s.others} package${s.others === 1 ? '' : 's'} looked fine.`);
  if (outcome === 'REVIEW') out.push('Nothing here is proven malicious, but a person should read it before installing.');

  const time = `${((report.timings?.total ?? 0) / 1000).toFixed(1)}s`;
  const next = nextLine(report, s.culprits);
  out.push('');
  if (outcome === 'PASS') {
    out.push(`Not checked: ${fast ? 'anything that only happens when the code is loaded or called (--fast)' : 'behavior that depends on the date, hostname or environment'}. Checked in ${time}.`);
  } else {
    if (next) out.push(next);
    out.push(`Checked in ${time}. Full report: ${printable(`${report.workDir ?? ''}/report.json`)}`);
  }
  out.push('');
  out.push(...opinionLines(report, { fast }));
  return out;
}
