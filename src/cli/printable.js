// Everything a package controls (names, paths, argv, README text) is attacker-controlled: nothing is printed
// without passing through here (design principle 5). Kept in its own module so render.js and summary.js can both
// use it without importing each other.
export const printable = (s) => String(s).replace(/[^\x20-\x7e]/g, (c) => `\\x${c.charCodeAt(0).toString(16).padStart(2, '0')}`);
