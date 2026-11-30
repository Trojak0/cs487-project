// Trace integrity (red-team finding RT-7). The strace logs sit in the sandbox's one writable directory, so an
// install script can delete or truncate its own log (redteam-tamper-delete was judged SAFE, "No install
// scripts ran"; redteam-tamper-truncate left a hole of zero bytes and a stray tail). This module DETECTS that,
// after the run, on the host, from evidence the script cannot take back:
//
//   1. npm announces every lifecycle script before it runs it ("> name@1.0.0 postinstall" on stdout, because
//      install.js passes --foreground-scripts). stdout reaches the host through the sandbox's pipe as it is
//      written, so a script can ADD lines to it but never remove npm's. A script npm announced with no trace
//      log of its own is TRACE_MISSING.
//   2. strace keeps writing at its own file offset after a truncation, so a truncated log starts with a run of
//      NUL bytes. Honest logs are text and never contain NUL. Any NUL is TRACE_TAMPERED.
//   3. A sidecar (script.<pid>.meta, written by the wrapper before strace starts) without its log means the
//      log was deleted: TRACE_TAMPERED.
//
// Both are HIGH: an honest package has no reason to touch the analyzer's evidence, and doing so means the rest
// of the trace cannot be trusted. Limits, written down: npm's stdout is capped at 64 KB in install.js, so a
// script that floods stdout can push LATER banners out (the first script's banner always survives, it is
// printed before the script runs); a script that tampers only with a log it is not the author of is still
// caught by (2) or (3). Prevention (a channel the script cannot write to at all) is the real fix and needs
// install.js: see docs/findings-redteam.md.
import { existsSync, readdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { readRegularFile } from './safe-read.js';

// "> name@version event" with name possibly scoped. npm prints the script text on the next line.
const BANNER = /^> ((?:@[^\s@/]+\/)?[^\s@]+)@(\S+) (preinstall|install|postinstall)$/gm;
const clean = (s) => String(s).replace(/[\u0000-\u001f\u007f-\u009f]/g, '?').slice(0, 200);
const finding = (rule, origin, summary, evidence) => ({ rule, severity: 'HIGH', origin, summary, evidence });

/** Number of NUL bytes in a log, or -1 when the path is not a regular file (RT-10: a symlink, FIFO, device or a
 *  file too large to be a log); 0 when it is unreadable or missing. A NUL is one byte in UTF-8 and never part of a
 *  longer sequence, so counting them in the decoded text counts them in the file. */
function nulBytes(path) {
  try {
    let n = 0;
    for (const ch of readRegularFile(path)) if (ch === '\u0000') n++;
    return n;
  } catch (e) { return e.code === 'ETASTER_REFUSED' ? -1 : 0; }
}

/** The finding for a trace log with `n` zero bytes in it. */
export function holeFinding(path, n) {
  return finding('TRACE_TAMPERED', 'trace', `Trace log ${clean(path.split('/').pop())} has a hole of ${n} zero bytes: it was truncated while the package ran, so the evidence before the cut is gone`, [{ type: 'trace', file: clean(path), nulBytes: n }]);
}

/** NUL-hole check for any list of trace files. */
export function tamperedLogs(paths) {
  const out = [];
  for (const p of paths) {
    const n = nulBytes(p);
    // RT-10: a trace log that is a symlink, a FIFO or a device was put there by the package; an honest strace
    // writes a regular file.
    if (n < 0) {
      out.push(finding('TRACE_TAMPERED', 'trace', `Trace log ${clean(p.split('/').pop())} is not a regular file (a symlink, FIFO or device): the package replaced it, so nothing it logged can be checked`, [{ type: 'trace', file: clean(p), replaced: true }]));
    } else if (n > 0) out.push(holeFinding(p, n));
  }
  return out;
}

/**
 * @param {import('../install/types.js').InstallResult} r   a scripts-only install result
 * @returns {Array<{rule:string, severity:'HIGH', origin:string, summary:string, evidence:Object[]}>}
 */
export function checkTraceIntegrity(r) {
  if (!r?.trace) return [];
  const dir = dirname(r.trace);
  if (!existsSync(dir)) return [];
  const names = readdirSync(dir);
  const logs = names.filter((f) => /^script\.\d+\.log$/.test(f));
  const out = tamperedLogs(logs.map((f) => join(dir, f)));

  for (const meta of names.filter((f) => /^script\.\d+\.meta$/.test(f))) {
    if (!logs.includes(meta.replace(/\.meta$/, '.log'))) {
      out.push(finding('TRACE_TAMPERED', 'trace', `The sidecar ${clean(meta)} exists but its trace log was deleted`, [{ type: 'trace', file: clean(meta) }]));
    }
  }

  // Announced scripts vs traced scripts. Match by name and event; a traced script whose sidecar was lost
  // (package null) can stand for any one announcement.
  const announced = [...String(r.output?.stdout ?? '').matchAll(BANNER)].map((m) => ({ name: m[1], version: m[2], event: m[3] }));
  const traced = [...(r.scriptsRun ?? [])];
  const missing = [];
  for (const a of announced) {
    let i = traced.findIndex((t) => t.package === a.name && t.event === a.event);
    if (i < 0) i = traced.findIndex((t) => t.package === null);
    if (i >= 0) traced.splice(i, 1); else missing.push(a);
  }
  for (const a of missing) {
    out.push(finding('TRACE_MISSING', `lifecycle:${clean(a.name)}:${clean(a.event)}`,
      `npm ran ${clean(a.name)}@${clean(a.version)} ${clean(a.event)}, but no usable trace of it exists: its log was deleted, never written, or damaged beyond reading, so nothing it did can be checked`,
      [{ type: 'script', name: clean(a.name), version: clean(a.version), event: clean(a.event) }]));
  }
  return out;
}
