// npm run eval:resolve-benign [-- --out=datasets/benign-candidates.json] [--force]
// Needs network (one registry request per popular name, one at a time). Downloads nothing but metadata; runs nothing.
import { POPULAR } from '../src/metadata/popular.js';
import { assertComplete, buildCandidatesFile, parseResolveArgs, resolveAll, writeCandidatesFile } from '../src/eval/benign-resolve.js';

let args;
try { args = parseResolveArgs(process.argv.slice(2)); } catch (e) { console.error(`eval:resolve-benign: ${e.message}`); process.exit(2); }

try {
  const names = [...POPULAR];
  const { candidates, counts } = await resolveAll(names, { log: (l) => console.log(l) });
  console.log(`\nok ${counts.ok}, not-found ${counts['not-found']}, unresolved ${counts.unresolved}, error ${counts.error}`);
  assertComplete(candidates); // any error: nothing is written
  const ok = candidates.filter((c) => c.status === 'ok');
  console.log(`of the ${ok.length} resolved: ${ok.filter((c) => c.declaresInstallScript).length} declare an install script, ${ok.filter((c) => c.gypfile).length} gypfile, ${ok.filter((c) => c.deprecated).length} deprecated`);
  for (const c of candidates.filter((x) => x.status === 'unresolved')) console.log(`unresolved: ${c.name} (${c.reason})`);
  writeCandidatesFile(args.out, buildCandidatesFile({ names, candidates, resolvedAt: new Date().toISOString() }), { force: args.force });
  console.log(`wrote ${args.out}`);
} catch (e) {
  console.error(`eval:resolve-benign: ${e.message}`);
  process.exit(1);
}
