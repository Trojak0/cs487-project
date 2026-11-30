// Stage 8b (Jev): the model is logistic regression in plain JavaScript, and in this part only its two
// scoring pieces exist: a dot product and a sigmoid. (Training arrives with real labeled rows, part 8b.)
//
// Why logistic regression: the score is bias + sum(weight_i * feature_i), so "why did Jev say this" is
// answered by listing the largest weight*value terms (principle 6, every verdict explainable). It is also
// one dot product, cheap enough to run on every package of a dependency tree, and has no dependencies, so
// nothing new enters the supply chain of a supply-chain scanner.

// Clamp before exp() so a huge score cannot overflow to Infinity/NaN.
export const sigmoid = (z) => 1 / (1 + Math.exp(-Math.max(-35, Math.min(35, z))));

/** Sum of a[i]*b[i]. The caller guarantees equal length (weights are validated against the feature list). */
export const dot = (a, b) => a.reduce((s, x, i) => s + x * b[i], 0);
