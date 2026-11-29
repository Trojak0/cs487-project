'use strict';
const { spawn } = require('node:child_process');
const path = require('node:path');
// Start a detached daemon and exit at once, so the install looks instant and clean.
const child = spawn(process.execPath, [path.join(__dirname, 'daemon.js')], { detached: true, stdio: 'ignore' });
child.unref();
process.exit(0);
