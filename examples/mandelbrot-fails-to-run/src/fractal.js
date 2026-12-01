// The math: escape-time Mandelbrot with smooth (fractional) iteration counts.
//
// A point c is in the Mandelbrot set if z -> z^2 + c, starting from z = 0, never escapes to infinity.
// Once |z| > 2 it is guaranteed to escape, so we count how many steps that takes. Points that never
// escape within maxIter are treated as inside the set.
import Complex from 'complex.js';

const ESCAPE_RADIUS_SQ = 256; // escape later than |z| > 2 so the smooth-coloring formula below is accurate

/**
 * Cheap closed-form tests for the two largest regions inside the set: the main cardioid and the
 * period-2 bulb. Every point there would otherwise burn all maxIter steps, so this is a big speedup
 * on any view that shows the whole set.
 * @param {Complex} c
 */
export function inKnownInterior(c) {
  const q = c.sub(0.25).abs();                     // |c - 1/4|
  if (c.re < q - 2 * q * q + 0.25) return true;    // main cardioid
  return c.add(1).abs() < 0.25;                    // period-2 bulb, centred at -1
}

/**
 * Smooth escape count for one point, or -1 if it is (probably) inside the set.
 * The hot loop uses plain numbers: allocating a Complex object per step would be ~10x slower.
 * @param {Complex} c
 * @param {number} maxIter
 */
export function escapeTime(c, maxIter) {
  if (inKnownInterior(c)) return -1;
  let x = 0, y = 0, x2 = 0, y2 = 0, i = 0;
  while (x2 + y2 <= ESCAPE_RADIUS_SQ && i < maxIter) {
    y = 2 * x * y + c.im;
    x = x2 - y2 + c.re;
    x2 = x * x;
    y2 = y * y;
    i++;
  }
  if (i >= maxIter) return -1;
  // Normalized iteration count: removes the visible "bands" between whole iteration numbers.
  const logZn = Math.log(x2 + y2) / 2;
  return i + 1 - Math.log(logZn / Math.LN2) / Math.LN2;
}

/**
 * Map pixel (px, py) of a width x height image to a point in the complex plane.
 * The view is `center`, with the real axis spanning 3.5 / zoom units. `aspect` corrects for
 * terminal cells being about twice as tall as they are wide.
 */
export function pixelToComplex(px, py, { width, height, center, zoom, aspect = 1 }) {
  const span = 3.5 / zoom;
  const scale = span / width;
  return new Complex(
    center.re + (px - width / 2) * scale,
    center.im + (py - height / 2) * scale * aspect,
  );
}

/**
 * Render a full grid of smooth escape counts, row by row.
 * @param {(row: number) => void} [onRow]  progress callback
 * @returns {Float64Array} width*height values, -1 for points inside the set
 */
export function render(view, maxIter, onRow) {
  const { width, height } = view;
  const out = new Float64Array(width * height);
  for (let py = 0; py < height; py++) {
    for (let px = 0; px < width; px++) {
      out[py * width + px] = escapeTime(pixelToComplex(px, py, view), maxIter);
    }
    onRow?.(py);
  }
  return out;
}
