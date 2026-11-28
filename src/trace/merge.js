// Scripts-only tracing produces one strace log per lifecycle script (script.<pid>.log), plus a small
// sidecar (script.<pid>.meta) naming the package and lifecycle event npm was running.
// Merge the logs into the single chronological log the normalizer expects, and report which scripts ran.
import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const timeKey = (line) => /^\d+\s+(\d{2}:\d{2}:\d{2}\.\d+)/.exec(line)?.[1] ?? '';
const firstPid = (lines) => {
  const m = lines.length ? /^(\d+)\s/.exec(lines[0]) : null;
  return m ? Number(m[1]) : null;
};

// The name comes from the package being analyzed, so it is untrusted text that ends up in reports.
const clean = (s) => s.replace(/[\u0000-\u001f\u007f]/g, '?').slice(0, 200);

/**
 * Read `<name>\t<event>`. Anything that does not parse cleanly returns null, which the normalizer
 * labels `lifecycle:unknown`: a missing or mangled sidecar must never make a script's behavior
 * disappear into the npm baseline.
 */
function readMeta(dir, logPid) {
  const file = join(dir, `script.${logPid}.meta`);
  if (!existsSync(file)) return null;
  const parts = readFileSync(file, 'utf8').split('\n')[0].split('\t');
  if (parts.length !== 2 || !parts[0] || !parts[1]) return null;
  return { package: clean(parts[0]), event: clean(parts[1]) };
}

/**
 * @param {string} dir      directory holding script.<pid>.log files
 * @param {string} outFile  merged log to write (written even if empty: no scripts ran = nothing to see)
 * @returns {{ files: number, lines: number, scripts: Array<{ pid: number, package: string|null, event: string|null }> }}
 *   scripts: one entry per script that ran. `pid` is the script's root process as it appears in the
 *   trace (the first pid in its log; strace forks it, so it differs from the log file's own number).
 *   package/event are null when the sidecar is missing or unreadable.
 */
export function mergeTraceFiles(dir, outFile) {
  const files = readdirSync(dir).filter((f) => /^script\.\d+\.log$/.test(f));
  const lines = [];
  const scripts = [];
  for (const f of files) {
    const own = readFileSync(join(dir, f), 'utf8').split('\n').filter(Boolean);
    const pid = firstPid(own);
    if (pid !== null) {
      const meta = readMeta(dir, /^script\.(\d+)\.log$/.exec(f)[1]);
      scripts.push({ pid, package: meta?.package ?? null, event: meta?.event ?? null });
    }
    lines.push(...own);
  }
  // Timestamps are fixed-width, so string order is time order. Array.prototype.sort is stable,
  // which keeps lines with equal timestamps in their original order.
  lines.sort((a, b) => (timeKey(a) < timeKey(b) ? -1 : timeKey(a) > timeKey(b) ? 1 : 0));
  writeFileSync(outFile, lines.length ? `${lines.join('\n')}\n` : '');
  scripts.sort((a, b) => a.pid - b.pid);
  return { files: files.length, lines: lines.length, scripts };
}
