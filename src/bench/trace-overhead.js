// Benchmark: how much does tracing slow an install down?
//   npm run bench:trace               (5 runs per mode)
//   npm run bench:trace -- --runs=10
// Modes: untraced, full trace (plain and --seccomp-bpf), scripts-only trace. Reports min and median wall time per mode.
import { execFileSync } from 'node:child_process';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { installPackage } from '../install/install.js';

const runs = Number(process.argv.find((a) => a.startsWith('--runs='))?.split('=')[1] ?? 5);
const fixture = fileURLToPath(new URL('../../test/fixtures/hello-pkg', import.meta.url));
const packDir = mkdtempSync(join(tmpdir(), 'taster-bench-'));
const tgz = join(packDir, execFileSync('npm', ['pack', fixture, '--pack-destination', packDir, '--silent'], { encoding: 'utf8' }).trim());

const modes = [
  { name: 'untraced', opts: { trace: false } },
  { name: 'all, strace', opts: { trace: true, traceScope: 'all', seccompBpf: false } },
  { name: 'all, seccomp-bpf', opts: { trace: true, traceScope: 'all', seccompBpf: true } },
  { name: 'scripts only (default)', opts: { trace: true, traceScope: 'scripts', seccompBpf: true } },
];

const median = (xs) => [...xs].sort((a, b) => a - b)[Math.floor(xs.length / 2)];
const results = [];
for (const mode of modes) {
  const times = [];
  let failure = null;
  for (let i = 0; i < runs + 1; i++) { // first run is a warm-up and is discarded
    const r = await installPackage({ source: { kind: 'tarball', path: tgz }, ...mode.opts });
    if (r.error) { failure = r.error; break; }
    if (i > 0) times.push(r.run.durationMs);
  }
  results.push({ mode: mode.name, times, failure });
}

const base = results[0].times.length ? median(results[0].times) : null;
console.log(`\ninstall wall time over ${runs} runs (ms)\n`);
console.log('mode'.padEnd(24), 'min'.padStart(7), 'median'.padStart(8), 'vs untraced'.padStart(13));
for (const r of results) {
  if (r.failure) { console.log(r.mode.padEnd(24), `FAILED: ${r.failure}`); continue; }
  const med = median(r.times);
  console.log(r.mode.padEnd(24), String(Math.min(...r.times)).padStart(7), String(med).padStart(8), base ? `${(med / base).toFixed(1)}x`.padStart(13) : '');
}
