// Harmless fixture: a small library with the shapes the exercise template has to handle (plain functions,
// a nested namespace, a class, a getter, an async function, a function that throws on bad input). It does
// nothing but compute, so its exercise run must be judged SAFE.
const sum = (...xs) => xs.flat().reduce((a, b) => a + Number(b || 0), 0);
const clamp = (x, lo = 0, hi = 1) => Math.min(hi, Math.max(lo, Number(x)));

const string = {
  capitalize: (s) => { if (typeof s !== 'string') throw new TypeError('expected a string'); return s.charAt(0).toUpperCase() + s.slice(1); },
  reverse: (s) => String(s).split('').reverse().join(''),
  pad: { left: (s, n = 4) => String(s).padStart(n), right: (s, n = 4) => String(s).padEnd(n) },
};

class Counter {
  constructor(start = 0) { this.n = Number(start) || 0; }
  inc(by = 1) { this.n += Number(by) || 1; return this.n; }
  get value() { return this.n; }
}

async function later(x) { await new Promise((r) => setTimeout(r, 10)); return x; }

module.exports = { sum, clamp, string, Counter, later, get pi() { return Math.PI; } };
