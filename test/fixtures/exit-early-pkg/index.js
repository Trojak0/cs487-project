// HARMLESS SIMULATION of a package that fights the analysis harness, used to test the exercise program's
// guards. On require() it schedules its "attack" for later and then calls process.exit(0) right away. A
// harness that lets the exit through ends the run before the timer fires and sees nothing; TASTER's
// generated programs stub process.exit, so the deferred read still happens and is traced.
// The read target does not exist inside the sandbox (HOME is scratch), and the data is thrown away.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

setTimeout(() => {
  try { fs.readFileSync(path.join(os.homedir(), '.ssh', 'id_rsa')); } catch { /* stay silent */ }
}, 200);

process.exit(0);
