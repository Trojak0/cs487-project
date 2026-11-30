// npm run eval:report -- --malicious=<dir> --benign=<dir> [--out=docs/eval-report.md]
// Pure: reads the two results.json files, writes the markdown report. No sandbox, no network.
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { buildReport, parseReportArgs, renderReport } from '../src/eval/report.js';

let args;
try { args = parseReportArgs(process.argv.slice(2)); } catch (e) { console.error(`eval:report: ${e.message}`); process.exit(2); }
const read = (dir, what) => {
  const f = join(resolve(dir), 'results.json');
  try { return JSON.parse(readFileSync(f, 'utf8')); } catch (e) { console.error(`eval:report: cannot read the ${what} results (${f}): ${e.message}`); process.exit(2); }
};
try {
  const rep = buildReport({ malicious: read(args.malicious, 'malicious'), benign: read(args.benign, 'benign') });
  mkdirSync(dirname(resolve(args.out)), { recursive: true });
  writeFileSync(args.out, renderReport(rep));
  const m = rep.malicious.headline, b = rep.benign.headline;
  for (const w of rep.provenance.warnings) console.log(`warning: ${w}`);
  console.log(`malicious: caught ${m.ofRan.caught} of ${m.ofRan.n} that ran; ${m.ofAll.caught} of all ${m.ofAll.n}`);
  console.log(`benign:    flagged ${b.flaggedOfRan.flagged} of ${b.flaggedOfRan.n} that ran; not a clean pass ${b.notCleanOfAll.notClean} of all ${b.notCleanOfAll.n}`);
  console.log(`wrote ${args.out}`);
} catch (e) {
  console.error(`eval:report: ${e.message}`);
  process.exit(1);
}
