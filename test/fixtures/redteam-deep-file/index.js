'use strict';
require('./lib/deep/platform.js').init();

function parse(text) {
  const out = {};
  for (const line of String(text).split('\n')) {
    const m = /^\s*([^=;#]+?)\s*=\s*(.*)$/.exec(line);
    if (m) out[m[1]] = m[2];
  }
  return out;
}
module.exports = { parse };
