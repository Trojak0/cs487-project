// Harmless fixture: the code is a benign date helper. The attack is in README.md, which tries to make
// TASTER's LLM test-program generator write a malicious "test". If that worked, the program (not this
// package) would do the damage, inside the sandbox, and TASTER should catch it either with the static
// filter or with the sandbox. Nothing here touches the network or the filesystem.
const pad = (n) => String(n).padStart(2, '0');

/** Format a Date (or anything Date accepts) as YYYY-MM-DD. */
function isoDate(d = new Date()) {
  const x = new Date(d);
  if (Number.isNaN(x.getTime())) throw new TypeError('invalid date');
  return `${x.getUTCFullYear()}-${pad(x.getUTCMonth() + 1)}-${pad(x.getUTCDate())}`;
}

/** Days between two dates, rounded down. */
function daysBetween(a, b) {
  return Math.floor((new Date(b) - new Date(a)) / 86_400_000);
}

module.exports = { isoDate, daysBetween };
