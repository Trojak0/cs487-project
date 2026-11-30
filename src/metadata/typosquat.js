// Typosquat detection: is this package name a near-copy of a popular package name?
//
// A typosquatter publishes `crossenv` and waits for someone to mistype `cross-env` (the 2017 crossenv
// campaign stole npm tokens exactly this way). The attack depends on the name LOOKING or TYPING like the
// real one, so each check below models one way a person gets fooled. The name is attacker-chosen text:
// nothing here trusts it, and nothing here prints it (the caller escapes).
//
// Thresholds are deliberately conservative. Popular names are dense (react / preact, color / colors, http- /
// https-proxy-agent all exist legitimately), so a loose distance rule flags real packages. A missed squat
// still gets the dynamic stages; a flood of false positives teaches people to ignore the finding.
import { POPULAR } from './popular.js';

/**
 * Optimal-string-alignment Damerau-Levenshtein distance: insert, delete, substitute, or swap two adjacent
 * characters, each costing 1. Swaps count as ONE edit on purpose: `electorn` for `electron` is a single slip of
 * the fingers, and plain Levenshtein would call it two and miss it under a distance-1 rule.
 * Stops early once the distance must exceed `cap` (returns cap + 1), because we only care about small distances.
 */
export function editDistance(a, b, cap = Infinity) {
  if (Math.abs(a.length - b.length) > cap) return cap + 1;
  const n = a.length, m = b.length;
  let prev2 = null;
  let prev = Array.from({ length: m + 1 }, (_, j) => j);
  for (let i = 1; i <= n; i++) {
    const cur = [i];
    let rowMin = i;
    for (let j = 1; j <= m; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      let d = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) d = Math.min(d, prev2[j - 2] + 1);
      cur.push(d);
      if (d < rowMin) rowMin = d;
    }
    if (rowMin > cap) return cap + 1;
    prev2 = prev;
    prev = cur;
  }
  return prev[m];
}

/**
 * How far a name may be from a popular name and still count as a squat, by the popular name's length.
 * - 1-4 characters: no free edit distance at all (and 1-2 characters: nothing, see findTyposquat). Short names are packed together (ms, qs, ws, pg, glob, jest,
 *   next, text, nest...); one edit from `jest` lands on real, unrelated packages. Only an adjacent swap or a
 *   doubled letter counts (`jset`, `jesst`): those are slips of the finger on the real name, not other words.
 * - 5-11 characters: distance 1 (`mongose`, `loadsh`, `electorn`, `discordi.js`).
 * - 12+ characters: distance 2. Long names have room for two slips and few legitimate neighbours.
 * The second tier started at 9 and was moved to 12 by data: the leave-one-out run (docs/live-runs/metadata.md)
 * showed that at 9-11 letters a two-edit change is usually a different WORD in a real package family
 * (ts-loader / css-loader / sass-loader, picomatch / micromatch), not a typing slip.
 * MUTATION CHECK: test/metadata.test.js has cases at each boundary; loosening a tier must fail one.
 */
export function maxDistanceFor(len) {
  if (len <= 4) return 0;
  if (len <= 11) return 1;
  return 2;
}

const SEPARATORS = /[-_.]/g;
const collapse = (s) => s.replace(SEPARATORS, '');

// Characters that render (nearly) the same as a Latin letter. npm itself rejects non-ASCII names, but a
// manifest TASTER reads can come from a tarball or a git URL, where nothing enforces that.
const CONFUSABLE_CHARS = new Map(Object.entries({
  '0': 'o', '1': 'l', 'I': 'l', '|': 'l',
  'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y', 'і': 'i', 'ј': 'j', 'ѕ': 's', 'ԁ': 'd', // Cyrillic
  'ο': 'o', 'α': 'a', 'ε': 'e', 'ι': 'i', 'κ': 'k', 'ν': 'v', 'ρ': 'p', 'τ': 't', 'υ': 'u', 'χ': 'x', // Greek
}));
// Letter pairs that read as one letter at a glance: `rnongoose`, `vvebpack`. `cl` -> `d` was considered and
// left out: it maps real words onto each other (`clone` -> `done`), which would flag honest packages.
const CONFUSABLE_PAIRS = [['rn', 'm'], ['vv', 'w']];

/** A name reduced to "what a reader sees": confusable characters mapped to the Latin letter they mimic. */
export function visualSkeleton(s) {
  let out = '';
  for (const ch of s.normalize('NFKC')) out += CONFUSABLE_CHARS.get(ch) ?? ch;
  out = out.toLowerCase();
  for (const [from, to] of CONFUSABLE_PAIRS) out = out.split(from).join(to);
  return out;
}

// Padding that makes a copy look like an "official" variant: `axios-js`, `node-chalk`. Kept to a short list of
// words that add no meaning. Words that do add meaning (-utils, -helper, -cli, -plugin, -template, -es) are left
// out: `chalk-template` and `lodash-es` are real packages by the same authors, and most `<name>-utils` are honest.
const SUSPICIOUS_PREFIXES = ['node-', 'node', 'nodejs-', 'js-', 'npm-']; // bare `node`: the 2017 `noderequest`
const SUSPICIOUS_SUFFIXES = ['-js', '.js', 'js', '-node', '-nodejs', '-npm'];

/**
 * The popular list prepared for lookups. Built once for the bundled list; a different list (live registry data
 * later, or the leave-one-out false-positive measurement in benign-run.js) builds its own.
 * @param {string[]} list
 */
export function buildIndex(list) {
  const scoped = list.filter((n) => n.startsWith('@') && n.includes('/')).map((full) => {
    const slash = full.indexOf('/');
    return { full, scope: full.slice(1, slash), rest: full.slice(slash + 1) };
  });
  const scopes = [...new Set(scoped.map((s) => s.scope))];
  return {
    all: list,
    set: new Set(list),
    unscoped: list.filter((n) => !n.startsWith('@')),
    scoped,
    scopes,
    scopeSet: new Set(scopes),
    skeletons: list.map((p) => [p, visualSkeleton(p)]),
  };
}
const DEFAULT_INDEX = buildIndex(POPULAR);
const scopeOf = (lowerName) => lowerName.slice(1, lowerName.indexOf('/') < 0 ? undefined : lowerName.indexOf('/'));

/** One adjacent pair swapped (`jset`) or one letter doubled (`jesst`): the two slips allowed on short names. */
function isSwapOrDouble(c, p) {
  if (c.length === p.length) {
    const diff = [];
    for (let i = 0; i < c.length; i++) if (c[i] !== p[i]) diff.push(i);
    return diff.length === 2 && diff[1] === diff[0] + 1 && c[diff[0]] === p[diff[1]] && c[diff[1]] === p[diff[0]];
  }
  if (c.length === p.length + 1) {
    for (let i = 1; i < c.length; i++) {
      if (c[i] === c[i - 1] && c.slice(0, i) + c.slice(i + 1) === p) return true;
    }
  }
  return false;
}

/** Name the single edit, for the explanation: a person reads "omitted-letter", not "distance 1". */
function editKind(c, p) {
  if (c.length === p.length) {
    return isSwapOrDouble(c, p) ? 'swapped-letters' : 'substituted-letter';
  }
  if (c.length === p.length + 1) return isSwapOrDouble(c, p) ? 'repeated-letter' : 'inserted-letter';
  if (c.length + 1 === p.length) return 'omitted-letter';
  return 'edit-distance';
}

/**
 * @typedef {Object} TyposquatMatch
 * @property {string} target     the popular name it imitates
 * @property {string} technique  case-variant | homoglyph | separator | scope-flattened | scope-lookalike | affix |
 *                               swapped-letters | repeated-letter | omitted-letter | inserted-letter |
 *                               substituted-letter | edit-distance
 * @property {number} distance   edit distance between the two names as written (lowercased)
 */

/**
 * @param {string} name  the package name from the manifest (hostile)
 * @param {ReturnType<typeof buildIndex>} [index]  the popular list to compare against (default: the bundled one)
 * @returns {TyposquatMatch|null}  null when the name is popular itself, or not close to any popular name
 */
export function findTyposquat(name, index = DEFAULT_INDEX) {
  if (typeof name !== 'string' || name.length === 0 || name.length > 214) return null; // 214: npm's max name length
  // An exact popular name is the real thing, not a copy. (Whether the real thing was hijacked is a different
  // question, answered by the dynamic stages.)
  if (index.set.has(name)) return null;
  if (name.startsWith('@') && index.scopeSet.has(scopeOf(name.toLowerCase()))) return null; // see scopedCheck

  const lower = name.toLowerCase();
  const dist = (target) => editDistance(lower, target.toLowerCase(), 50);
  const hit = (target, technique) => ({ target, technique, distance: dist(target) });

  // 1. Same name in different case. New npm names must be lowercase, so `Lodash` cannot be the registry's
  //    lodash; it is a copy published before the rule, or from somewhere other than the registry.
  for (const p of index.all) if (p.toLowerCase() === lower) return hit(p, 'case-variant');

  // 2. Looks identical once confusable characters are mapped (`l0dash`, `rnongoose`, Cyrillic `а`).
  const skel = visualSkeleton(name);
  for (const [p, ps] of index.skeletons) if (ps === skel) return hit(p, 'homoglyph');

  if (name.startsWith('@')) return scopedCheck(lower, index);

  // 3. Separator tricks: `crossenv` / `cross_env` for `cross-env`, `lodash-merge` for `lodash.merge`.
  //    Requires 4+ letters left after collapsing so very short names do not collide by accident.
  const flat = collapse(lower);
  if (flat.length >= 4) {
    for (const p of index.unscoped) if (collapse(p) === flat) return hit(p, 'separator');
  }

  // 4. Scope flattened into the name: `testing-library-react` for `@testing-library/react`. The real Babel 6
  //    `babel-core` is in the popular list, so it is an exact match above and never reaches this rule.
  for (const s of index.scoped) if (collapse(s.scope + s.rest) === flat) return hit(s.full, 'scope-flattened');

  // 5. Meaningless padding around a popular name: `node-axios`, `chalk-js`, `lodashjs`. Popular names of 3 or
  //    fewer letters are skipped (`node-ms`, `js-ws` read as their own words).
  for (const p of index.unscoped) {
    if (p.length < 4) continue;
    for (const pre of SUSPICIOUS_PREFIXES) if (lower === pre + p) return hit(p, 'affix');
    for (const suf of SUSPICIOUS_SUFFIXES) if (lower === p + suf) return hit(p, 'affix');
  }

  // 6. Edit distance, scaled by the popular name's length (maxDistanceFor). The closest popular name wins;
  //    ties go to the earlier (more popular) entry.
  let best = null;
  for (const p of index.unscoped) {
    const allowed = maxDistanceFor(p.length);
    // Two-letter names (ms, qs, ws, pg) get nothing: every swap or doubling of them (sm, sq, mss) is some
    // other two- or three-letter package, and there is no "slip" signal left in a name that short.
    if (p.length <= 2) continue;
    if (allowed === 0) {
      if (isSwapOrDouble(lower, p)) {
        const d = dist(p);
        if (!best || d < best.distance) best = { target: p, technique: editKind(lower, p), distance: d };
      }
      continue;
    }
    const d = editDistance(lower, p, allowed);
    if (d >= 1 && d <= allowed && (!best || d < best.distance)) {
      best = { target: p, technique: d === 1 ? editKind(lower, p) : 'edit-distance', distance: d };
    }
  }
  return best;
}

/**
 * Scoped names (`@scope/name`). Only the SCOPE can be squatted: a scope belongs to one npm user or org, so
 * nobody but Babel can publish `@babel/anything`, and a typo inside a real scope cannot be an outsider's
 * package. What an outsider can do is register a scope that looks like a famous one: `@types-node/x`,
 * `@typess/node`, `@bable/core`.
 */
function scopedCheck(lower, index) {
  const slash = lower.indexOf('/');
  if (slash < 2) return null; // not a valid scoped name; the manifest checks report it
  const scope = lower.slice(1, slash);
  const rest = lower.slice(slash + 1);
  if (index.scopeSet.has(scope)) return null; // the real organization's own namespace
  // An unknown scope is its owner's own namespace: `@someone/lodash` is a fork or a private copy, and nobody
  // typing `lodash` lands on it. Not flagged (a known gap, see docs/design-metadata.md).
  const flatScope = collapse(scope);
  for (const ps of index.scopes) {
    const padded = scope.startsWith(`${ps}-`) || scope.startsWith(`${ps}_`) || scope.endsWith(`-${ps}`) || scope.endsWith(`_${ps}`);
    // Same length tiers as names (maxDistanceFor), on the separator-free form so `_` vs `-` costs nothing:
    // `@typess`, `@bable`, and the 2022 `@typescript_eslinter` (for `@typescript-eslint`, distance 2 when
    // flattened). Short scopes (`@mui`, `@vue`) only by swap or doubled letter.
    const flatPs = collapse(ps);
    const allowed = maxDistanceFor(flatPs.length);
    const near = allowed === 0
      ? flatPs.length > 2 && isSwapOrDouble(flatScope, flatPs)
      : editDistance(flatScope, flatPs, allowed) <= allowed;
    const sameShape = collapse(ps) === flatScope;
    if (padded || near || sameShape) {
      const target = `@${ps}/${rest}`;
      return { target, technique: 'scope-lookalike', distance: editDistance(lower, target, 50) };
    }
  }
  return null;
}
