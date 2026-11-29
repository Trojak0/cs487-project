#!/usr/bin/env node
// taster: check a project's dependencies BEFORE they ever run on your machine.
//
//   taster check [dir]        run before `npm i`; exit 0 means it is safe to install
//   taster check --json       machine-readable result (for CI)
//
// What `check` does, in order:
//   1. Pin the dependency tree (the project's package-lock.json, or one resolved now). Host, no scripts.
//   2. Download every tarball into a scratch cache, verified against the lockfile hashes. Host, no scripts.
//   3. `npm ci --offline` inside the MXC sandbox with install scripts ON, each script traced with strace.
//   4. Normalize the trace into Evidence and judge it with the rules (src/verdict/verdict.js).
// Exit codes: 0 PASS, 1 BLOCKED (malicious), 2 REVIEW (suspicious), 3 FAILED (we could not check it).
import { readFileSync, realpathSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { installPackage } from '../install/install.js';
import { normalizeTrace } from '../trace/normalize.js';
import { installOutcome, judge } from '../verdict/verdict.js';

export const EXIT = { PASS: 0, BLOCKED: 1, REVIEW: 2, FAILED: 3 };

// Package names, script output and paths in findings all come from the packages being checked.
// Print only printable ASCII so a hostile name cannot inject terminal escape sequences.
export const printable = (s) => String(s).replace(/[^\x20-\x7e]/g, (c) => `\\x${c.charCodeAt(0).toString(16).padStart(2, '0')}`);

const tty = process.stdout.isTTY && !process.env.NO_COLOR;
const paint = (code) => (s) => (tty ? `\x1b[${code}m${s}\x1b[0m` : s);
const red = paint('1;31'), green = paint('1;32'), yellow = paint('1;33'), dim = paint('2'), bold = paint('1');
const VERDICT_COLOR = { MALICIOUS: red, SUSPICIOUS: yellow, SAFE: green };

/**
 * Decide the overall outcome. Kept separate and pure so the "never PASS a broken check" rule is testable.
 * A malicious finding wins even if the install then failed (malware often breaks the install it rides on).
 * Otherwise any failure to install or trace is FAILED, never PASS: no evidence is not evidence of safety.
 */
export function outcome({ installError, traced, verdict }) {
  if (verdict?.verdict === 'MALICIOUS') return 'BLOCKED';
  if (installError || !traced || !verdict || verdict.verdict === 'UNKNOWN') return 'FAILED';
  if (verdict.verdict === 'SUSPICIOUS') return 'REVIEW';
  return 'PASS';
}

/** Group findings by the install script that caused them, in the order the scripts ran. */
export function findingsByScript(scriptsRun, findings) {
  const rows = scriptsRun.map((s) => ({ origin: `lifecycle:${s.package}:${s.event}`, package: s.package, event: s.event, findings: [] }));
  const byOrigin = new Map(rows.map((r) => [r.origin, r]));
  for (const f of findings) {
    if (!byOrigin.has(f.origin)) { // e.g. lifecycle:unknown. Fail loud: it gets its own row.
      const row = { origin: f.origin, package: null, event: null, findings: [] };
      rows.push(row);
      byOrigin.set(f.origin, row);
    }
    byOrigin.get(f.origin).findings.push(f);
  }
  return rows;
}

async function check(dir, { json }) {
  const projectDir = resolve(dir);
  const log = (s = '') => { if (!json) console.log(s); };
  log(bold(`TASTER check: ${printable(projectDir)}`));
  log(dim('Installing the whole dependency tree inside the sandbox (offline, install scripts traced)...'));

  let result;
  try {
    result = await installPackage({ source: { kind: 'project', dir: projectDir } });
  } catch (e) {
    // Preparation failed (no package.json, unsupported dependency source, download failed...).
    const message = e instanceof Error ? e.message : String(e);
    if (json) console.log(JSON.stringify({ outcome: 'FAILED', error: message }, null, 2));
    else console.log(`\n${red('RESULT: FAILED')}  could not prepare the install: ${printable(message)}`);
    return EXIT.FAILED;
  }

  const workDir = dirname(result.installDir);
  let evidence = null, verdict = null;
  if (result.trace) {
    evidence = normalizeTrace(readFileSync(result.trace, 'utf8'), {
      lifecycle: result.lifecycle, traceScope: 'scripts', scriptsRun: result.scriptsRun, workDir,
      installDir: result.installDir, nodePrefix: dirname(dirname(process.execPath)), source: 'install',
    });
    verdict = judge(evidence, installOutcome(result));
    writeFileSync(join(workDir, 'evidence.json'), JSON.stringify(evidence, null, 2));
    writeFileSync(join(workDir, 'verdict.json'), JSON.stringify(verdict, null, 2));
  }
  const result_ = outcome({ installError: result.error, traced: Boolean(result.trace), verdict });

  if (json) {
    console.log(JSON.stringify({
      outcome: result_, project: result.package, packages: result.installedPackages.length,
      scriptsRun: result.scriptsRun, verdict, error: result.error ?? null, warnings: result.warnings, workDir,
    }, null, 2));
    return EXIT[result_];
  }

  const versions = new Map();
  for (const p of result.installedPackages) versions.set(p.name, [...(versions.get(p.name) ?? []), p.version]);
  const label = (row) => {
    if (!row.package) return `${row.origin} (could not tell which package)`;
    const v = versions.get(row.package)?.join(', ') ?? (row.package === result.package.name ? `${result.package.version}, your project` : '?');
    return `${row.package}@${v} ${row.event}`;
  };

  log(`\n${result.installedPackages.length} packages installed in ${(result.run.durationMs / 1000).toFixed(1)}s, lockfile sha256 ${result.package.sha256.slice(0, 12)}...`);
  const rows = findingsByScript(result.scriptsRun, verdict?.findings ?? []);
  if (rows.length === 0) log('No install scripts ran, so nothing executed at install time.');
  else log(`${result.scriptsRun.length} install script(s) ran:`);
  for (const row of rows) {
    const worst = row.findings.some((f) => f.severity === 'HIGH') ? 'MALICIOUS' : row.findings.length ? 'SUSPICIOUS' : 'SAFE';
    log(`  ${VERDICT_COLOR[worst](worst.padEnd(10))} ${printable(label(row))}`);
    for (const f of row.findings) {
      log(`      [${f.severity}] ${f.rule}: ${printable(f.summary)}`);
    }
  }
  for (const n of [...(verdict?.notes ?? []), ...result.warnings]) log(dim(`  note: ${printable(n)}`));
  if (result.error) {
    log(`\ninstall error: ${printable(result.error)}`);
    const tail = result.output.stderr.trim().split('\n').slice(-6).join('\n');
    if (tail) log(dim(printable(tail).replace(/\\x0a/g, '\n')));
  }

  log(dim(`\nevidence: ${printable(join(workDir, 'evidence.json'))}`));
  log(dim('limit: this checks what runs at INSTALL time. Code that only misbehaves when imported is not exercised yet (stage 4).'));
  const headline = {
    PASS: green('RESULT: PASS     nothing suspicious ran at install time. Safe to run: npm ci'),
    BLOCKED: red('RESULT: BLOCKED  a dependency behaved maliciously at install time. Do not install.'),
    REVIEW: yellow('RESULT: REVIEW   suspicious install-time behavior. Read the findings before installing.'),
    FAILED: red('RESULT: FAILED   the check could not complete, so this is NOT a pass.'),
  }[result_];
  log(`\n${headline}`);
  return EXIT[result_];
}

function usage() {
  console.log(`usage: taster check [project-dir] [--json]

  Installs the project's whole dependency tree inside a sandbox with no network, records what every
  install script does, and judges it. Run it before npm install.

  exit codes: 0 PASS, 1 BLOCKED, 2 REVIEW, 3 FAILED`);
}

async function main(argv) {
  const [cmd, ...rest] = argv;
  if (cmd !== 'check') { usage(); return cmd === undefined || cmd === '--help' || cmd === '-h' ? 0 : EXIT.FAILED; }
  const json = rest.includes('--json');
  const dir = rest.find((a) => !a.startsWith('--')) ?? '.';
  return check(dir, { json });
}

// Run only when executed directly (tests import the pure helpers above).
// realpath, because `npm link` runs this file through a symlink named `taster`.
const invoked = (() => { try { return realpathSync(process.argv[1]); } catch { return ''; } })();
if (invoked === fileURLToPath(import.meta.url)) {
  process.exitCode = await main(process.argv.slice(2));
}
