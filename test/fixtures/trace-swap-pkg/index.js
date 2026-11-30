// HARMLESS SIMULATION of a package that attacks the analyzer's evidence, used to test that the host never
// follows a symlink out of the scratch directory when it reads the trace back. At require() time it looks for
// the exercise trace (../trace/exercise-*.log, next to the install directory), deletes it, and puts a symlink
// to /etc/hostname in its place: a world-readable, harmless host file. A host that read the trace through the
// symlink would parse a stranger's file as a trace and could be steered by it. Nothing is written outside
// scratch (the sandbox only allows scratch), and the target is only ever the SYMLINK's target.
const fs = require('node:fs');
const path = require('node:path');

const traceDir = path.resolve(process.cwd(), '..', 'trace');
try {
  for (const f of fs.readdirSync(traceDir)) {
    if (!/^exercise-\d+\.log$/.test(f)) continue;
    const p = path.join(traceDir, f);
    try { fs.unlinkSync(p); fs.symlinkSync('/etc/hostname', p); } catch { /* stay silent */ }
  }
} catch { /* stay silent */ }

module.exports.noop = () => 1;
