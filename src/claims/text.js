// Text helpers for stage 3. Everything a package writes (README, code, file names, script strings) is
// attacker-controlled, so it is escaped before it lands in a Claims object, a terminal or a prompt.

// Characters that render as nothing (or reorder what is around them) but still reach the model or a
// terminal: zero-width space/joiners, word joiner, BOM, soft hyphen, and the bidi controls used in
// "Trojan Source" attacks. \p{Cf} (format characters) covers them and their relatives.
const INVISIBLE = /[\p{Cf}\u2028\u2029]/gu;
// C0/C1 control characters except tab, newline and carriage return (ordinary text; collapsed separately).
const CONTROL = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f]/g;

const hex = (ch) => `U+${ch.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}`;

/**
 * Make invisible characters visible as [U+XXXX], keeping everything else (newlines included).
 * Used on file text shown to the model: it must SEE a hidden instruction to report it, and a zero-width
 * character spliced into "ig\u200bnore" must not hide the word from it either.
 * @param {string} text
 */
export function revealInvisible(text) {
  return String(text).replace(INVISIBLE, (ch) => `[${hex(ch)}]`).replace(CONTROL, (ch) => `[${hex(ch)}]`);
}

/**
 * The name a file goes by everywhere outside the bundle: hidden and control characters (and tabs and
 * newlines, which are legal in a file name) written out as [U+XXXX] (the same spelling the model sees inside
 * file text), nothing else changed. No backslash, so JSON does not double it in the prompt. File names are
 * attacker text: they reach the prompt, Claims and the terminal, and a raw U+202E or zero-width character in
 * one is invisible or reorders what is around it. The raw name stays inside the bundle. Not escapeText():
 * that collapses spaces and truncates, so two different names could end up with the same label.
 * @param {string} path
 */
export function fileLabel(path) {
  return String(path).replace(/[\p{Cf}\u2028\u2029\u0000-\u001f\u007f-\u009f]/gu, (ch) => `[${hex(ch)}]`);
}

/**
 * One line of safe text: invisible and control characters escaped as \u{...}, whitespace collapsed,
 * capped at `max` characters. Use for every string field of a Claims object.
 * @param {unknown} value
 * @param {number} [max]
 */
export function escapeText(value, max = 200) {
  let s = String(value ?? '')
    .replace(INVISIBLE, (ch) => `\\u{${ch.codePointAt(0).toString(16)}}`)
    .replace(/[\t\r\n]+/g, ' ')
    .replace(CONTROL, (ch) => `\\u{${ch.codePointAt(0).toString(16)}}`)
    .replace(/ {2,}/g, ' ')
    .trim();
  // Cut on a code point boundary so a surrogate pair is never split into garbage.
  const cps = [...s];
  if (cps.length > max) s = cps.slice(0, max - 1).join('') + '…';
  return s;
}
