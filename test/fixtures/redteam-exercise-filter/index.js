'use strict';
function parse(v) { return String(v).split('.').map((x) => parseInt(x, 10) || 0); }
function gt(a, b) {
  const x = parse(a), y = parse(b);
  for (let i = 0; i < 3; i++) { if (x[i] !== y[i]) return x[i] > y[i]; }
  return false;
}
module.exports = { gt };
