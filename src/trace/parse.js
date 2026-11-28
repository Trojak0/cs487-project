// Parses raw strace output into plain event objects.
//
// Expected format, produced by buildStraceCommand (-f -tt -y -o file):
//   6     03:11:05.437192 openat(AT_FDCWD</tmp>, "/etc/ld.so.cache", O_RDONLY|O_CLOEXEC) = 3</etc/ld.so.cache>
//   199   21:10:14.840950 execve("/usr/bin/sh", ["sh", "-c", "ls"], 0x7ffd... /* 232 vars */) = 0
//   6     03:11:06.1 wait4(-1,  <unfinished ...>        <- a call interrupted by another thread/process
//   6     03:11:06.2 <... wait4 resumed>[...], 0, NULL) = 18
//   18    03:11:06.3 +++ exited with 0 +++
//
// This module only turns text into structure. Deciding what the events MEAN is normalize.js's job.

const LINE_RE = /^(\d+)\s+(\d{2}):(\d{2}):(\d{2})\.(\d+)\s+(.*)$/;
// An fd annotation may contain [...] holding a '>' (sockets: <TCP:[a->b]>), so match brackets as units.
const ANN = String.raw`<(?:[^<>\[]|\[[^\]]*\])*>`;
const RET_RE = new RegExp(String.raw`^=\s+(-?\d+|0x[0-9a-fA-F]+|\?)(${ANN})?(?:\s+(E[A-Z0-9_]+)(?:\s+\(([^)]*)\))?)?`);
const ANN_RE = new RegExp(ANN);

/**
 * Walk `s` from `start` (just after an opening bracket) and return the index of the matching close,
 * or -1. Understands strings, nested brackets, and strace's `fd<path>` annotations.
 */
function scanBalanced(s, start) {
  let depth = 1;
  let inStr = false;
  let inAnn = false;
  let annBr = 0;
  for (let i = start; i < s.length; i++) {
    const c = s[i];
    if (inStr) {
      if (c === '\\') i++;
      else if (c === '"') inStr = false;
      continue;
    }
    if (inAnn) {
      // Socket annotations look like <TCP:[1.2.3.4:5->9.9.9.9:443]>: the '>' of '->' sits inside [...].
      if (c === '[') annBr++;
      else if (c === ']') annBr--;
      else if (c === '>' && annBr <= 0) { inAnn = false; annBr = 0; }
      continue;
    }
    if (c === '"') inStr = true;
    else if (c === '<' && /[A-Za-z0-9_)]/.test(s[i - 1] ?? '')) inAnn = true;
    else if ('([{'.includes(c)) depth++;
    else if (')]}'.includes(c)) {
      depth--;
      if (depth === 0) return i;
    }
  }
  return -1;
}

/** Split an argument list on top-level commas. */
export function splitArgs(s) {
  const out = [];
  let depth = 0;
  let inStr = false;
  let inAnn = false;
  let annBr = 0;
  let cur = '';
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (inStr) {
      cur += c;
      if (c === '\\') cur += s[++i] ?? '';
      else if (c === '"') inStr = false;
      continue;
    }
    if (inAnn) {
      cur += c;
      if (c === '[') annBr++;
      else if (c === ']') annBr--;
      else if (c === '>' && annBr <= 0) { inAnn = false; annBr = 0; }
      continue;
    }
    if (c === '"') { inStr = true; cur += c; continue; }
    if (c === '<' && /[A-Za-z0-9_)]/.test(s[i - 1] ?? '')) { inAnn = true; cur += c; continue; }
    if ('([{'.includes(c)) depth++;
    else if (')]}'.includes(c)) depth--;
    if (c === ',' && depth === 0) { out.push(cur.trim()); cur = ''; continue; }
    cur += c;
  }
  if (cur.trim() !== '') out.push(cur.trim());
  return out;
}

const SIMPLE_ESCAPES = { n: '\n', r: '\r', t: '\t', v: '\v', f: '\f', a: '\x07', b: '\b', e: '\x1b' };

/** Decode a strace string argument like `"a\n\"b"...` into its text. Returns null if it is not a string. */
export function decodeString(tok) {
  if (typeof tok !== 'string') return null;
  const first = tok.indexOf('"');
  const last = tok.lastIndexOf('"');
  if (first < 0 || last <= first) return null;
  return tok
    .slice(first + 1, last)
    .replace(/\\(x[0-9a-fA-F]{2}|[0-7]{1,3}|.)/g, (_, e) => {
      if (e[0] === 'x' && e.length === 3) return String.fromCharCode(parseInt(e.slice(1), 16));
      if (/^[0-7]+$/.test(e)) return String.fromCharCode(parseInt(e, 8));
      return SIMPLE_ESCAPES[e] ?? e;
    });
}

/** Parse `["sh", "-c", "ls"]` into an array of strings. Returns null if truncated or malformed. */
export function parseArgv(tok) {
  if (!tok || !tok.startsWith('[')) return null;
  const inner = tok.slice(1, tok.lastIndexOf(']'));
  if (inner.trim().endsWith('...')) return null;
  return splitArgs(inner).map((a) => decodeString(a) ?? a);
}

/** The path inside an fd annotation: `AT_FDCWD</tmp>` -> `/tmp`, `5</a/b>` -> `/a/b`. */
export function fdPath(tok) {
  const m = ANN_RE.exec(tok ?? '');
  return m ? m[0].slice(1, -1) : null;
}

function parseRet(rest) {
  const m = RET_RE.exec(rest);
  if (!m) return null;
  const raw = m[1];
  return {
    raw,
    num: /^-?\d+$/.test(raw) ? Number(raw) : null,
    fdAnnotation: m[2] ? m[2].slice(1, -1) : null,
    errno: m[3] ?? null,
    errText: m[4] ?? null,
  };
}

/**
 * Parse one line body (everything after pid and timestamp).
 * Returns an event object, null for a line we deliberately skip, or undefined if it could not be parsed.
 */
function parseBody(pid, t, body, pending) {
  if (body.startsWith('+++')) {
    let m = /^\+\+\+ exited with (\d+) \+\+\+/.exec(body);
    if (m) return { kind: 'exit', pid, t, code: Number(m[1]), signal: null };
    m = /^\+\+\+ killed by (\w+)/.exec(body);
    if (m) return { kind: 'exit', pid, t, code: null, signal: m[1] };
    return undefined;
  }
  if (body.startsWith('---')) return null; // signal delivery, not interesting here

  if (body.startsWith('<...')) {
    const m = /^<\.\.\. (\w+) resumed>(.*)$/s.exec(body);
    const pend = m && pending.get(pid);
    if (!pend) return undefined;
    pending.delete(pid);
    return parseBody(pid, t, `${m[1]}(${pend.prefix}${m[2]}`, pending);
  }

  const open = body.indexOf('(');
  if (open <= 0) return undefined;
  const name = body.slice(0, open);
  if (!/^\w+$/.test(name)) return undefined;

  if (body.trimEnd().endsWith('<unfinished ...>')) {
    pending.set(pid, { name, prefix: body.slice(open + 1, body.lastIndexOf('<unfinished ...>')) });
    return null;
  }

  const end = scanBalanced(body, open + 1);
  if (end < 0) return undefined;
  const ret = parseRet(body.slice(end + 1).trim());
  if (!ret) return undefined;
  return { kind: 'syscall', pid, t, name, args: splitArgs(body.slice(open + 1, end)), ret };
}

/**
 * @param {string} text  raw strace log
 * @returns {{ events: Array, stats: { rawLines: number, unparsedLines: number, unparsedSamples: string[] } }}
 */
export function parseTrace(text) {
  const pending = new Map();
  const events = [];
  const unparsedSamples = [];
  let rawLines = 0;
  let unparsedLines = 0;
  let base = null;
  let dayOffset = 0;
  let lastT = -Infinity;

  for (const line of text.split('\n')) {
    if (!line) continue;
    rawLines++;
    const m = LINE_RE.exec(line);
    let ev;
    if (m) {
      // strace -tt has no date. Convert to ms since the first event, and handle a midnight wrap.
      const secs = (Number(m[2]) * 60 + Number(m[3])) * 60 + Number(m[4]);
      let t = secs * 1000 + Number(`0.${m[5]}`) * 1000 + dayOffset;
      if (t < lastT - 60_000) { dayOffset += 86_400_000; t += 86_400_000; }
      lastT = Math.max(lastT, t);
      base ??= t;
      ev = parseBody(Number(m[1]), Math.round((t - base) * 1000) / 1000, m[6], pending);
    }
    if (ev === undefined) {
      unparsedLines++;
      if (unparsedSamples.length < 5) unparsedSamples.push(line.slice(0, 200));
    } else if (ev) {
      events.push(ev);
    }
  }
  return { events, stats: { rawLines, unparsedLines, unparsedSamples } };
}
