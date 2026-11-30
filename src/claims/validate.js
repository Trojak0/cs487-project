// Stage 3, step 4b: validate what the model returned, ourselves.
//
// Structured output constrains the SHAPE of the reply, but the reply is still written by a model that just
// read attacker text. So we check it as if it were package input (it effectively is):
//   - Wrong shape or an out-of-enum value: reject the whole reply. A model that breaks the schema is not
//     reliable on the rest of it either, and the caller falls back to the static extractor.
//   - A statement citing a file we never showed: drop that statement and say so in notes. An invented
//     source is exactly what a confused or injected model produces, and stage 7 would be pointing at
//     nothing.
//   - A quote that does not occur in the cited file: keep the statement, drop the quote, note it.
//   - basis 'declared': dropped. Declared facts come from package.json deterministically (claims.js), the
//     model is not trusted on them (an injected model could say "declares no install scripts").
//   - Everything textual is escaped and length-capped; lists are capped.
import { CLAIMS_SHAPE } from './types.js';
import { escapeText, fileLabel } from './text.js';

export const MAX_STATEMENTS = 40;
const MAX_HINTS = 20;
const MAX_SUSPICIONS = 5;
const POLARITY = ['does', 'does-not'];
const WHEN = ['install', 'import', 'runtime'];
const BASIS = ['declared', 'documented', 'inferred'];
const HINT_KEYS = ['hosts', 'ports', 'paths', 'programs', 'envVars'];

// Words that express absence. A quote backing a "does-not" must contain one ("no network", "works offline",
// "never phones home", "zero dependencies", "doesn't spawn"); "This is a JavaScript bundler" does not.
const ABSENCE_WORDS = /\b(no|not|never|none|nothing|without|zero|offline|free|pure)\b|n't\b/i;
// ...and must be about the statement's category. Live run 2: "Works completely offline" was cited for
// filesystem and process absences, "No dependencies" for a network absence. Stems, matched anywhere.
const CATEGORY_WORDS = {
  network: /network|internet|offline|online|http|request|connect|socket|dns|phone|telemetry|upload|download|remote|server|host|address|url|fetch/i,
  filesystem: /file|disk|fs\b|director|folder|write|writ|read|storage|path/i,
  process: /process|spawn|exec|shell|command|script|native|binar|pure|build|compil|install|program|subprocess/i,
  environment: /env|variable|system info|hostname|user ?info|platform/i,
};

export class ClaimsValidationError extends Error {}

const fail = (msg) => { throw new ClaimsValidationError(msg); };
const isObj = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);

function exactKeys(obj, keys, where) {
  const extra = Object.keys(obj).filter((k) => !keys.includes(k));
  if (extra.length) fail(`${where}: unexpected field(s) ${extra.map((k) => escapeText(k, 40)).join(', ')}`);
  for (const k of keys) if (!(k in obj)) fail(`${where}: missing field ${k}`);
}

function oneOf(v, allowed, where) {
  if (!allowed.includes(v)) fail(`${where}: ${escapeText(JSON.stringify(v), 60)} is not one of ${allowed.join('|')}`);
}

/**
 * Normalize one hint list: ports must be integers 1..65535; everything else non-empty strings.
 * @returns {(string|number)[]}
 */
function hintList(v, key, where) {
  if (!Array.isArray(v)) fail(`${where}.hints.${key}: not an array`);
  const out = [];
  for (const x of v) {
    if (key === 'ports') {
      if (!Number.isInteger(x) || x < 1 || x > 65535) fail(`${where}.hints.ports: ${escapeText(JSON.stringify(x), 40)} is not a port`);
      out.push(x);
    } else {
      if (typeof x !== 'string') fail(`${where}.hints.${key}: contains a non-string`);
      const s = escapeText(x, key === 'paths' ? 200 : 120);
      if (s) out.push(s);
    }
  }
  return [...new Set(out)].slice(0, MAX_HINTS);
}

/**
 * @param {unknown} data   the parsed model reply (see LLM_SCHEMA in llm.js)
 * @param {{ path: string, label?: string, text: string }[]} shown   the files that were actually in the prompt
 * @returns {{ purpose: string|null, statements: Omit<import('./types.js').ClaimStatement, 'id'>[], suspicions: string[], notes: string[] }}
 * @throws {ClaimsValidationError} when the reply is structurally wrong (the caller falls back)
 */
export function validateLlmClaims(data, shown) {
  const notes = [];
  if (!isObj(data)) fail('reply is not an object');
  exactKeys(data, ['purpose', 'statements', 'suspicions'], 'reply');
  if (typeof data.purpose !== 'string') fail('reply.purpose: not a string');
  if (!Array.isArray(data.statements)) fail('reply.statements: not an array');
  if (!Array.isArray(data.suspicions) || data.suspicions.some((s) => typeof s !== 'string')) fail('reply.suspicions: not an array of strings');

  // Keyed by LABEL: the model saw (and cites) the label, never the raw name. See fileLabel in text.js.
  const byPath = new Map(shown.map((f) => [f.label ?? fileLabel(f.path), f.text]));
  const statements = [];
  data.statements.forEach((s, i) => {
    const where = `statement ${i + 1}`;
    if (!isObj(s)) fail(`${where}: not an object`);
    exactKeys(s, ['category', 'polarity', 'when', 'text', 'hints', 'source', 'basis'], where);
    oneOf(s.category, CLAIMS_SHAPE.categories, `${where}.category`);
    oneOf(s.polarity, POLARITY, `${where}.polarity`);
    oneOf(s.when, WHEN, `${where}.when`);
    oneOf(s.basis, BASIS, `${where}.basis`);
    if (typeof s.text !== 'string') fail(`${where}.text: not a string`);
    if (!isObj(s.hints)) fail(`${where}.hints: not an object`);
    exactKeys(s.hints, HINT_KEYS, `${where}.hints`);
    if (!isObj(s.source)) fail(`${where}.source: not an object`);
    exactKeys(s.source, ['file', 'quote'], `${where}.source`);
    if (typeof s.source.file !== 'string' || typeof s.source.quote !== 'string') fail(`${where}.source: file and quote must be strings`);

    const hints = {};
    for (const k of HINT_KEYS) {
      const list = hintList(s.hints[k], k, where);
      if (list.length) hints[k] = list;
    }
    // Checked last so a structurally broken reply is still rejected as a whole, never half-accepted.
    const fileText = byPath.get(s.source.file);
    if (fileText === undefined) {
      notes.push(escapeText(`dropped model ${where}: cites ${JSON.stringify(s.source.file)}, which was not shown to it`, 300));
      return;
    }
    if (s.basis === 'declared') {
      notes.push(`dropped model ${where}: basis 'declared' comes from package.json, not from the model`);
      return;
    }
    const text = escapeText(s.text);
    if (!text) { notes.push(`dropped model ${where}: empty text`); return; }
    const source = { file: s.source.file };
    const quote = s.source.quote.trim();
    if (quote) {
      // Whitespace-insensitive, so a quote that re-wraps a README line still counts as found.
      const squash = (t) => t.replace(/\s+/g, ' ');
      if (squash(fileText).includes(squash(quote))) source.quote = escapeText(quote, 160);
      else notes.push(escapeText(`model ${where}: quote not found in ${s.source.file}, quote removed`, 300));
    }
    // Absence claims are the sharpest input to stage 7 (a "does-not" that is then observed is a
    // contradiction), so a false one turns a benign package into a finding. The first live run showed
    // Haiku inventing them: "README does not document network access" became network does-not/documented
    // for esbuild, whose install script really does download. Two deterministic gates:
    if (s.polarity === 'does-not' && s.basis === 'inferred') {
      // Not seeing something in (partial, maybe truncated) code is not the package claiming its absence.
      notes.push(`dropped model ${where}: an absence inferred from code is not a claim (only the package's own words are)`);
      return;
    }
    if (s.polarity === 'does-not' && !(source.quote && ABSENCE_WORDS.test(source.quote) && CATEGORY_WORDS[s.category].test(source.quote))) {
      // A documented absence must quote the package saying so, in words that express an absence of
      // this category's behavior. Lexical, so it can be fooled by an odd sentence; it catches the common
      // failure (a real absence quote reused for another category, or a quote with no absence at all).
      notes.push(escapeText(`dropped model ${where}: ${s.category} absence claim without a quote that states that absence`, 300));
      return;
    }
    statements.push({ category: s.category, polarity: s.polarity, when: s.when, text, hints, source, basis: s.basis });
  });
  if (statements.length > MAX_STATEMENTS) {
    notes.push(`model returned ${statements.length} statements; kept the first ${MAX_STATEMENTS}`);
    statements.length = MAX_STATEMENTS;
  }
  const purpose = escapeText(data.purpose, 200) || null;
  const suspicions = data.suspicions.map((s) => escapeText(s, 200)).filter(Boolean).slice(0, MAX_SUSPICIONS);
  return { purpose, statements, suspicions, notes };
}
