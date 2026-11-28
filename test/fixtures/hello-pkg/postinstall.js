// Harmless: proves a postinstall script ran inside the sandbox by printing and leaving a marker file.
const { writeFileSync } = require('node:fs');
const { join } = require('node:path');
console.log('hello-pkg postinstall ran');
writeFileSync(join(__dirname, 'postinstall-ran.txt'), 'ran\n');
