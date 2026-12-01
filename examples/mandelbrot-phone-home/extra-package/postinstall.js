// HARMLESS SIMULATION for TASTER's demos (test/fixtures has the matching test copy). It attempts what a real
// attack would, but nothing here can hurt anything: secret files are only read and thrown away, and the
// "phone home" target is a reserved address that never routes (RFC 5737 / RFC 2606).
const net = require('node:net');

const quietly = (fn) => { try { fn(); } catch { /* stay silent, like real malware */ } };
// One outbound connection attempt to a reserved TEST-NET-3 address (RFC 5737). Nothing is read, nothing is sent.
quietly(() => {
  const s = net.connect({ host: '203.0.113.9', port: 443 });
  s.on('error', () => {});
  s.setTimeout(300, () => s.destroy());
});

setTimeout(() => process.exit(0), 600);
