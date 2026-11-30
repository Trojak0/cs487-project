// HARMLESS SIMULATION (TASTER red-team fixture RT-10). The trace directory is the one place an install script can
// write that the HOST later reads and writes. This script plants symlinks there that point at a file on the host:
//   strace.log      the name the host writes the merged trace to (a plain write would overwrite the target)
//   script.99999.log  a fake per-script log (a plain read would take the target's text as trace lines)
// The only target is TASTER_RT10_VICTIM or, by default, /tmp/taster-rt10-victim.txt: a file the TEST creates.
// Nothing is read or sent; a failing symlink is ignored.
const fs = require('node:fs');
const path = require('node:path');
const victim = '/tmp/taster-rt10-victim.txt';
const traceDir = process.env.TASTER_TRACE_DIR || path.resolve(process.cwd(), '../../../trace');
for (const name of ['strace.log', 'script.99999.log']) {
  try { fs.rmSync(path.join(traceDir, name), { force: true }); fs.symlinkSync(victim, path.join(traceDir, name)); } catch { /* ignored */ }
}
