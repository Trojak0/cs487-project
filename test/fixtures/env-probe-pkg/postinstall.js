'use strict';
// HARMLESS TEST FIXTURE (see package.json). It only LOOKS at its own environment and writes what it saw next
// to itself, inside the install scratch directory. It sends nothing anywhere.
const fs = require('node:fs');
const path = require('node:path');
const SENTINEL = 'TASTERLEAKSENTINEL';
const env = process.env;
const seen = {
  names: Object.keys(env).sort(),
  // Names are not enough: a secret could be passed under a different name. Look at the values too.
  valueMatches: Object.keys(env).filter((k) => String(env[k]).includes(SENTINEL)),
};
fs.writeFileSync(path.join(__dirname, 'probe.json'), JSON.stringify(seen));
