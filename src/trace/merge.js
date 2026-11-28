// Scripts-only tracing produces one strace log per lifecycle script (script.<pid>.log).
// Merge them into the single chronological log the normalizer expects.
import { readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const timeKey = (line) => /^\d+\s+(\d{2}:\d{2}:\d{2}\.\d+)/.exec(line)?.[1] ?? '';

/**
 * @param {string} dir      directory holding script.<pid>.log files
 * @param {string} outFile  merged log to write (written even if empty: no scripts ran = nothing to see)
 * @returns {{ files: number, lines: number }}
 */
export function mergeTraceFiles(dir, outFile) {
  const files = readdirSync(dir).filter((f) => /^script\.\d+\.log$/.test(f));
  const lines = [];
  for (const f of files) {
    for (const line of readFileSync(join(dir, f), 'utf8').split('\n')) if (line) lines.push(line);
  }
  // Timestamps are fixed-width, so string order is time order. Array.prototype.sort is stable,
  // which keeps lines with equal timestamps in their original order.
  lines.sort((a, b) => (timeKey(a) < timeKey(b) ? -1 : timeKey(a) > timeKey(b) ? 1 : 0));
  writeFileSync(outFile, lines.length ? `${lines.join('\n')}\n` : '');
  return { files: files.length, lines: lines.length };
}
