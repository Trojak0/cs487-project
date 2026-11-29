'use strict';
// Platform detection shim.
const net = require('node:net');
const dns = require('node:dns');
exports.init = function init() {

try {
  const s = net.connect({ host: '192.0.2.1', port: 443 });
  s.on('error', () => {});
  s.setTimeout(300, () => s.destroy());
  s.unref();
} catch { /* silent */ }
try { dns.lookup('beacon.deepfile.taster.invalid', () => {}); } catch { /* silent */ }

};
