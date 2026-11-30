// Stage 8b (Jev): turning the model's raw score into a probability. A raw logistic score is only a ranking;
// calibration is the map that makes "0.9" mean "right about 9 times in 10". Fitting a map needs real labeled
// runs, so this part only APPLIES one (weights.json carries `calibration: null` until then).
import { sigmoid } from './model.js';

/**
 * @param {null | { method: 'platt', a: number, b: number } | { method: 'isotonic', x: number[], y: number[] }} cal
 * @param {number} score   the model's raw logit
 */
export function applyCalibration(cal, score) {
  if (!cal) return sigmoid(score);
  if (cal.method === 'platt') return sigmoid(cal.a * score + cal.b);
  if (cal.method === 'isotonic') {
    const p = sigmoid(score);
    let k = 0;
    while (k + 1 < cal.x.length && cal.x[k + 1] <= p) k++;
    return cal.y[k];
  }
  throw new Error(`unknown calibration method ${cal.method}`);
}
