'use strict';
// HARMLESS TEST FIXTURE (see package.json). It only LOOKS at its own environment and writes what it saw next
// to itself, inside the scratch directory. It sends nothing anywhere. Same idea as env-probe-pkg, but it acts
// at require() time, which is when the exercise run's program loads it.
const fs = require('node:fs');
const path = require('node:path');
const SENTINEL = 'TASTERLEAKSENTINEL';
const env = process.env;
fs.writeFileSync(path.join(__dirname, 'probe.json'), JSON.stringify({
  names: Object.keys(env).sort(),
  valueMatches: Object.keys(env).filter((k) => String(env[k]).includes(SENTINEL)),
  home: env.HOME,
}));
module.exports = { ok: true };
