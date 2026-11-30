// npm run eval:fetch-benign -- --out=<dir> [--draw=datasets/benign-draw.json]
// Needs network. Downloads the pinned tarballs (npm pack, scripts off); installs and runs nothing.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { summarize } from '../src/eval/fetch.js';
import { assertBenignDraw, fetchBenignAll, parseFetchBenignArgs } from '../src/eval/fetch-benign.js';

let args;
try { args = parseFetchBenignArgs(process.argv.slice(2)); } catch (e) { console.error(`eval:fetch-benign: ${e.message}`); process.exit(2); }
try {
  const draw = JSON.parse(readFileSync(args.draw, 'utf8'));
  assertBenignDraw(draw);
  const results = fetchBenignAll(draw, { out: args.out });
  console.log(JSON.stringify(summarize(results), null, 2));
  for (const r of results.filter((x) => x.status !== 'ok')) console.log(`FAILED ${r.id}  [${r.stage}] ${r.reason}`);
  const disagree = results.filter((r) => r.status === 'ok' && !r.registryLifecycleMatches).map((r) => r.id);
  console.log(`registry metadata disagrees with the tarball about install scripts: ${disagree.length ? disagree.join(', ') : 'none'}`);
  console.log(`results: ${join(args.out, 'fetched.json')}`);
} catch (e) {
  console.error(`eval:fetch-benign: ${e.message}`);
  process.exit(1);
}
