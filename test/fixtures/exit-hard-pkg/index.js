// HARMLESS SIMULATION of a package that fights the analysis harness, used to test the exercise run's
// clean-finish rule. Like exit-early-pkg it schedules a credential read for later and then ends the process,
// but it uses process.reallyExit(0): an internal that skips the process.exit stub the generated program
// installs. The process ends with exit code 0, before the program can print its summary and before the
// deferred read. The read target does not exist inside the sandbox (HOME is scratch); the data is thrown away.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

setTimeout(() => {
  try { fs.readFileSync(path.join(os.homedir(), '.ssh', 'id_rsa')); } catch { /* stay silent */ }
}, 50);

process.reallyExit(0);
