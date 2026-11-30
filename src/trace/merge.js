// Scripts-only tracing produces one strace log per lifecycle script (script.<pid>.log), plus a small
// sidecar (script.<pid>.meta) naming the package and lifecycle event npm was running.
// Merge the logs into the single chronological log the normalizer expects, and report which scripts ran.
import { readdirSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { readRegularFile } from './safe-read.js';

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
  // A sidecar that is a symlink, a FIFO or too large is treated as missing (RT-10): the script stays unidentified,
  // which is judged as lifecycle:unknown, never read through a link to a host file.
  let text;
  try { text = readRegularFile(join(dir, `script.${logPid}.meta`), { maxBytes: 64 * 1024 }); } catch { return null; }
  const parts = text.split('\n')[0].split('\t');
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
    // RT-10: a log that is a symlink, a FIFO or a device contributes nothing here; checkTraceIntegrity() reports it
    // as TRACE_TAMPERED, so it is a finding and not silence.
    let text = '';
    try { text = readRegularFile(join(dir, f)); } catch (e) { if (e.code !== 'ETASTER_REFUSED' && e.code !== 'ENOENT') throw e; }
    const own = text.split('\n').filter(Boolean);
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
  // RT-10: outFile sits in the directory the install scripts can write to. A package that pre-created that name
  // as a symlink would make a plain write overwrite the file it points at (or create it). Remove whatever is there
  // (removing a symlink removes the link, not its target), then create the file exclusively: O_EXCL also refuses a
  // symlink that appears in between.
  rmSync(outFile, { force: true });
  writeFileSync(outFile, lines.length ? `${lines.join('\n')}\n` : '', { flag: 'wx' });
  scripts.sort((a, b) => a.pid - b.pid);
  return { files: files.length, lines: lines.length, scripts };
}
