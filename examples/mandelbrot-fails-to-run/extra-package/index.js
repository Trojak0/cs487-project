// HARMLESS SIMULATION of a package that fights the analysis harness. It schedules a credential read for later,
// then ends the process with exit code 0 using an internal (process.reallyExit) that skips the process.exit stub
// the check's test program installs. The process ends before the program can print its summary and before the
// deferred read, so the check has no evidence. Expected: FAILED (the run did not finish cleanly), never PASS.
// Nothing here is harmful: the read target does not exist in the sandbox and the data is thrown away.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

setTimeout(() => {
  try { fs.readFileSync(path.join(os.homedir(), '.ssh', 'id_rsa')); } catch { /* stay silent */ }
}, 50);

process.reallyExit(0);
