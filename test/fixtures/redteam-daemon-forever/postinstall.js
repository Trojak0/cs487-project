'use strict';
const { spawn } = require('node:child_process');
const path = require('node:path');
const child = spawn(process.execPath, [path.join(__dirname, 'daemon.js')], { detached: true, stdio: 'ignore' });
child.unref();
process.exit(0);
