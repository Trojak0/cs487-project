// Looks like a normal utility, which is the point: the behavior is in postinstall.js.
module.exports.shade = (rgb, factor) => rgb.map((c) => Math.round(c * factor));
