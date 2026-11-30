// Harmless fixture: an ES module with top-level await. Node 24 can require() most ES modules, but not
// one with top-level await (ERR_REQUIRE_ASYNC_MODULE), so this is the shape that forces the exercise
// template onto its import() fallback. It only computes.
const table = await Promise.resolve({ a: 1, b: 2 });

export const lookup = (k) => table[k] ?? null;
export default function greet(name = 'world') { return `hello ${name}`; }
