// npm run eval:run -- --fetched=<dir> [--out=<dir>] [--limit=N] [--keep] [--llm] [--retry-failed]
// Runs the drawn samples through the real pipeline, one at a time, VM only. See docs/STATUS.md (Chunk B).
import { mkdirSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { parseEvalArgs, runEval } from '../src/eval/runner.js';
import { renderSummary, summarizeRows } from '../src/eval/summary.js';

let args;
try { args = parseEvalArgs(process.argv.slice(2)); } catch (e) { console.error(`eval:run: ${e.message}`); process.exit(2); }

const readJson = (p, what) => {
  try { return JSON.parse(readFileSync(p, 'utf8')); } catch (e) { console.error(`eval:run: cannot read ${what} (${p}): ${e.message}`); process.exit(2); }
};
const fetchedDir = resolve(args.fetched);
const outDir = resolve(args.out ?? args.fetched);
const draw = readJson(resolve(args.draw), 'the draw');
const fetched = readJson(join(fetchedDir, 'fetched.json'), 'fetched.json (run npm run eval:fetch first)');
mkdirSync(outDir, { recursive: true });

// First Ctrl-C: finish the sample in flight, save it, stop. Second: leave now (the file is already consistent).
let stop = false;
process.on('SIGINT', () => {
  if (stop) process.exit(130);
  stop = true;
  console.error('stopping after the current sample (Ctrl-C again to leave now)');
});

try {
  const r = await runEval({ draw, fetched, outDir, llm: args.llm, limit: args.limit, retryFailed: args.retryFailed, keep: args.keep, log: (l) => console.log(l), shouldStop: () => stop });
  console.log(`\nran ${r.ran}, already done ${r.skipped}, total ${r.total}${r.stopped ? ' (stopped early; run again to resume)' : ''}`);
  console.log(`results: ${join(outDir, 'results.json')}\n`);
  // Over every row in the file, not just this session's, so a resumed run ends with the whole picture.
  for (const l of renderSummary(summarizeRows(r.rows))) console.log(l);
} catch (e) {
  console.error(`eval:run: ${e.message}`);
  process.exit(1);
}
