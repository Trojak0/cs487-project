#!/usr/bin/env node
// Print the stage-2 metadata report for one package.json (or a directory holding one).
//   node src/metadata/cli.js <path-to-package.json-or-dir> [--json]
// Reads the manifest only; never runs or installs anything. Exit code 0 when the report was produced (whatever
// it found: judging is not this tool's job), 2 when the manifest could not be read.
//
// Everything printed is printable ASCII. The report's package text is already escaped by checkMetadata; the
// JSON form is ASCII-escaped once more so nothing (a bidi override in an unexpected field) reaches the terminal raw.
import { existsSync, readFileSync, statSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkMetadata, printable } from './metadata.js';

/** JSON with every non-ASCII or control character as a \u escape: still valid JSON, always safe to print. */
export const asciiJson = (v) => JSON.stringify(v, null, 2).replace(/[^\x20-\x7e\n]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);

/** One report as readable text, the shape `taster check` prints findings in. */
export function formatReport(report) {
  const lines = [`${report.package.name || '(no name)'}@${report.package.version || '(no version)'}`];
  if (!report.findings.length) lines.push('  no metadata findings');
  for (const f of report.findings) lines.push(`  [${f.severity}] ${f.rule}: ${printable(f.summary, 300)}`);
  const s = report.signals;
  lines.push(`  signals: installScripts=[${s.installScripts.join(',')}] repository=${s.hasRepository} author=${s.hasAuthor} `
    + `license=${s.hasLicense} typosquatOf=${s.typosquatOf ?? '-'} distance=${s.nameDistance ?? '-'} deps=${s.dependencyCount} scoped=${s.scoped}`);
  return lines.join('\n');
}

/** Read a manifest from a package.json path or a package directory and check it. Throws if unreadable. */
export function checkPath(path) {
  const isDir = statSync(path).isDirectory();
  const file = isDir ? join(path, 'package.json') : path;
  const manifest = JSON.parse(readFileSync(file, 'utf8'));
  return checkMetadata(manifest, { hasBindingGyp: existsSync(join(isDir ? path : dirname(path), 'binding.gyp')) });
}

function main(argv) {
  const args = argv.filter((a) => !a.startsWith('--'));
  if (args.length !== 1) {
    console.error('usage: node src/metadata/cli.js <path-to-package.json-or-dir> [--json]');
    return 2;
  }
  try {
    const report = checkPath(args[0]);
    console.log(argv.includes('--json') ? asciiJson(report) : formatReport(report));
    return 0;
  } catch (err) {
    console.error(`could not read ${printable(args[0])}: ${printable(err.message)}`);
    return 2;
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) process.exitCode = main(process.argv.slice(2));
