// Escape count -> RGB. Cosine palettes (a + b*cos(2*pi*(c*t + d))) give smooth, cyclic gradients
// from four small vectors, so they look good at every zoom level.
const PALETTES = {
  fire:   { a: [0.5, 0.5, 0.5], b: [0.5, 0.5, 0.5], c: [1.0, 1.0, 1.0], d: [0.0, 0.10, 0.20] },
  ocean:  { a: [0.5, 0.5, 0.5], b: [0.5, 0.5, 0.5], c: [1.0, 1.0, 0.5], d: [0.80, 0.90, 0.30] },
  neon:   { a: [0.5, 0.5, 0.5], b: [0.5, 0.5, 0.5], c: [2.0, 1.0, 0.0], d: [0.50, 0.20, 0.25] },
  mono:   { a: [0.5, 0.5, 0.5], b: [0.5, 0.5, 0.5], c: [1.0, 1.0, 1.0], d: [0.0, 0.0, 0.0] },
};

export const PALETTE_NAMES = Object.keys(PALETTES);

/**
 * @param {number} n  smooth escape count, or -1 for inside the set (drawn black)
 * @param {string} name  palette name
 * @returns {[number, number, number]} 0-255 RGB
 */
export function colorAt(n, name = 'fire') {
  if (n < 0) return [0, 0, 0];
  const { a, b, c, d } = PALETTES[name] ?? PALETTES.fire;
  const t = Math.sqrt(n) / 6; // sqrt spreads the colors out near the boundary, where all the detail is
  return [0, 1, 2].map((k) => Math.round(255 * Math.min(1, Math.max(0, a[k] + b[k] * Math.cos(2 * Math.PI * (c[k] * t + d[k]))))));
}
