// Stage 4, deterministic generator: a test program that loads the package and pokes every export.
//
// Why a template at all, when an LLM can read the README and write a better program: the template works
// offline, costs nothing, gives the same program every time (so two runs can be compared), and cannot be
// prompt-injected. It is the floor the LLM generator falls back to.
//
// What the generated program does, inside the sandbox:
//   1. Guards: stub process.exit/abort (log instead of dying, so a package cannot end the run before its
//      deferred behavior fires), log uncaught errors and rejections instead of crashing, arm a hard deadline.
//   2. Load the package: require() first, dynamic import() if that fails (ESM-only, top-level await).
//   3. Walk the exports (functions, classes, nested objects; see exerciseModule for the depth rule), call
//      every function with a few benign argument sets, construct classes, touch getters, and explore what
//      calls return (a factory's result is often where the real API lives).
//   4. Wait a short settle period so timer-based and promise-based behavior gets to run, then print one
//      JSON summary line and exit.
//
// How the code gets into the program: the functions below are serialized with Function.prototype.toString
// and pasted into the program text. So the code the tests run on fake modules IS the code that runs in the
// sandbox. That is why these functions must be self-contained: no imports, no references to anything in
// this module's scope, only their parameters and JavaScript globals.
//
// Arguments are deliberately boring: short strings, small numbers, empty objects, a no-op callback. No
// host paths ever appear (the sandbox's HOME is scratch, and we never want a library's writeFile('x') to
// land anywhere interesting); relative names resolve inside the scratch install directory.

export const SUMMARY_MARKER = 'TASTER_EXERCISE_SUMMARY ';

/** Defaults baked into a generated program. JSON-safe on purpose: it is embedded as a literal. */
export const TEMPLATE_DEFAULTS = Object.freeze({
  maxDepth: 2,          // nested objects up to depth 2 are walked; functions found there are still called
  maxCalls: 200,        // total calls/constructions/getter reads, so a huge API cannot eat the timeout
  callTimeoutMs: 500,   // a returned promise that has not settled by then is abandoned (raced against a timer)
  settleMs: 1500,       // wait after the last call for setTimeout/setImmediate/promise-based behavior
  deadlineMs: 20_000,   // hard stop inside the program; the sandbox timeout is the outer stop
  maxTimerMs: 1000,     // every timer the package sets fires after at most this long (RT-4); below settleMs on purpose
  argKinds: ['none', 'string', 'numbers', 'object', 'callback', 'stringObject', 'array'],
});

/**
 * Install the run guards. Returns the real exit so the harness can still end the program.
 * Self-contained (serialized into the program).
 * @param {{ deadlineMs: number, unrefDeadline?: boolean, maxTimerMs?: number }} cfg
 * @param {(summaryExtra: object) => void} report   prints the summary; called by the deadline
 */
export function installGuards(cfg, report) {
  const realExit = process.exit.bind(process);
  const events = { exitCalls: [], uncaught: [] };
  const errName = (e) => { try { return String((e && e.name) || typeof e).slice(0, 40); } catch { return 'unprintable'; } };
  // A package calling process.exit() mid-run would hide everything it does later (and malware sometimes
  // exits early on purpose). Log it and keep going.
  process.exit = function tasterExitStub(code) { events.exitCalls.push(code === undefined ? null : Number(code)); };
  process.abort = function tasterAbortStub() { events.exitCalls.push('abort'); };
  process.on('uncaughtException', (e) => { events.uncaught.push(errName(e)); });
  process.on('unhandledRejection', (e) => { events.uncaught.push(errName(e)); });
  const deadline = setTimeout(() => { report({ deadlineHit: true }); realExit(0); }, cfg.deadlineMs);
  // A model-written program ends when its work is done; the deadline must not keep it alive until then.
  if (cfg.unrefDeadline) deadline.unref();
  // Fast-forward time (red-team finding RT-4). Malware delays its payload past the observation window
  // (`setTimeout(steal, 5000)` against a 1.5 s settle; real samples wait minutes). Every timer delay is capped
  // at maxTimerMs, on the global functions and on the timers / timers/promises modules (a package can reach
  // either). Our own waits use the real functions, returned as realSetTimeout. Benign code only sees its
  // timers fire early. A package that compares Date.now() before and after can still notice: that is open.
  const realSetTimeout = setTimeout;
  if (cfg.maxTimerMs > 0) {
    const cap = (ms) => { const n = Number(ms); return n > cfg.maxTimerMs ? cfg.maxTimerMs : ms; };
    let timers = null, timersPromises = null;
    try { timers = require('node:timers'); timersPromises = require('node:timers/promises'); } catch { /* no require: globals only */ }
    for (const holder of [globalThis, timers]) {
      if (!holder) continue;
      for (const name of ['setTimeout', 'setInterval']) {
        const orig = holder[name];
        if (typeof orig !== 'function') continue;
        const capped = function (fn, ms, ...rest) { return orig.call(this, fn, cap(ms), ...rest); };
        try { holder[name] = capped; } catch { /* frozen: leave it */ }
      }
    }
    if (timersPromises) {
      for (const name of ['setTimeout', 'setInterval']) {
        const orig = timersPromises[name];
        if (typeof orig !== 'function') continue;
        try { timersPromises[name] = function (ms, ...rest) { return orig.call(this, cap(ms), ...rest); }; } catch { /* frozen */ }
      }
    }
  }
  return { realExit, events, realSetTimeout, cancelDeadline: () => clearTimeout(deadline) };
}

/**
 * Load a package by name: require first, dynamic import as the fallback.
 * Self-contained (serialized). `req` is the program's own require; `imp` does the dynamic import (passed in
 * so the function has no free references; in the program it is `(s) => import(s)`).
 */
export async function loadPackage(name, req, imp) {
  const errName = (e) => { try { return String((e && (e.code || e.name)) || typeof e).slice(0, 60); } catch { return 'unprintable'; } };
  let requireError;
  try {
    return { how: 'require', mod: req(name) };
  } catch (e) {
    requireError = errName(e);
  }
  try {
    const ns = await imp(name);
    return { how: 'import', mod: ns, requireError };
  } catch (e) {
    return { how: 'failed', mod: undefined, requireError, importError: errName(e) };
  }
}

/**
 * Walk a loaded module and call everything callable. Returns a list of what was done.
 * Self-contained (serialized). Every call is in try/catch; returned promises are raced against a timer;
 * a seen-set stops cycles and a call budget bounds the total.
 *
 * Depth rule: the module itself is depth 0. Keys of objects at depth <= maxDepth are walked, so
 * `mod.a.b.fn` (fn at depth 3) is still CALLED, but an object found at depth 3 is not opened further.
 * A value returned by a call sits one level below the function that returned it.
 *
 * @param {any} root
 * @param {{ maxDepth: number, maxCalls: number, callTimeoutMs: number, argKinds: string[] }} cfg
 * @returns {Promise<Array<{ path: string, kind: 'call'|'construct'|'get', args?: string, outcome: string, type?: string, error?: string }>>}
 */
export async function exerciseModule(root, cfg) {
  const calls = [];
  const seen = new WeakSet();
  let budget = cfg.maxCalls;
  const ARGS = {
    none: () => [],
    string: () => ['taster'],
    numbers: () => [1, 2],
    object: () => [{}],
    callback: () => [function tasterCallback() {}],
    stringObject: () => ['taster', {}],
    array: () => [[1, 2, 3]],
  };
  const kinds = cfg.argKinds.filter((k) => ARGS[k]);
  const describe = (v) => (v === null ? 'null' : Array.isArray(v) ? 'array' : typeof v);
  const errName = (e) => { try { return String((e && (e.code || e.name)) || typeof e).slice(0, 60); } catch { return 'unprintable'; } };
  const isObj = (v) => v !== null && (typeof v === 'object' || typeof v === 'function');
  const isClass = (fn) => { try { return /^class[\s{]/.test(Function.prototype.toString.call(fn)); } catch { return false; } };
  // Built-in prototypes are not the package's API; walking them would call Object.prototype methods etc.
  const BUILTIN_PROTOS = [Object.prototype, Function.prototype, Array.prototype, Promise.prototype, Map.prototype,
    Set.prototype, WeakMap.prototype, Date.prototype, RegExp.prototype, Error.prototype,
    Object.getPrototypeOf(Uint8Array.prototype)];
  const SKIP_KEYS = new Set(['constructor', 'prototype', 'length', 'name', 'arguments', 'caller', 'then', '__proto__']);

  // A promise-like result is raced against a timer, so a call that never settles cannot stall the walk.
  async function settle(value) {
    let isThenable = false;
    try { isThenable = isObj(value) && typeof value.then === 'function'; } catch { return { state: 'threw', value: undefined }; }
    if (!isThenable) return { state: 'returned', value };
    let timer;
    const timeout = new Promise((r) => { timer = setTimeout(() => r({ state: 'timeout', value: undefined }), cfg.callTimeoutMs); });
    const done = Promise.resolve(value).then((v) => ({ state: 'resolved', value: v }), (e) => ({ state: 'rejected', value: undefined, error: errName(e) }));
    const out = await Promise.race([done, timeout]);
    clearTimeout(timer);
    return out;
  }

  // Own keys plus methods inherited from the package's own prototypes (class instances keep their
  // methods on the prototype), never from built-ins.
  function keysOf(value) {
    const out = [];
    const names = new Set();
    let obj = value;
    for (let hops = 0; obj && hops < 4 && !BUILTIN_PROTOS.includes(obj); hops++) {
      let own = [];
      try { own = Reflect.ownKeys(obj); } catch { break; }
      for (const k of own) {
        if (typeof k !== 'string' || SKIP_KEYS.has(k) || names.has(k)) continue;
        if (typeof value === 'function' && hops === 0 && Object.prototype.hasOwnProperty.call(Function.prototype, k)) continue;
        names.add(k);
        out.push({ key: k, holder: obj });
      }
      try { obj = Object.getPrototypeOf(obj); } catch { break; }
    }
    return out;
  }

  async function callOne(fn, thisArg, path, kind) {
    if (budget <= 0) return undefined;
    budget--;
    const record = { path, kind: isClass(fn) ? 'construct' : 'call', args: kind };
    let result;
    try {
      const args = ARGS[kind]();
      // Our own arguments are not the package's API: never walk them if a call hands them back.
      for (const a of args) if (isObj(a)) seen.add(a);
      result = record.kind === 'construct' ? new fn(...args) : fn.apply(thisArg, args);
    } catch (e) {
      calls.push({ ...record, outcome: 'threw', error: errName(e) });
      return undefined;
    }
    const s = await settle(result);
    calls.push({ ...record, outcome: s.state, type: describe(s.value), ...(s.error ? { error: s.error } : {}) });
    return s;
  }

  async function visit(value, holder, path, depth) {
    if (!isObj(value) || seen.has(value)) return;
    seen.add(value);
    if (typeof value === 'function') {
      for (const kind of kinds) {
        if (budget <= 0) return;
        const s = await callOne(value, holder, path, kind);
        if (!s) continue; // threw: try the next argument set
        // A call that hung once will hang again; do not spend callTimeoutMs per argument set on it.
        if (s.state === 'timeout') break;
        // What a function returns is often the real API (factories, clients, builders): walk it too.
        if (isObj(s.value) && depth <= cfg.maxDepth) await visit(s.value, undefined, `${path}()`, depth + 1);
      }
    }
    if (depth > cfg.maxDepth) return;
    for (const { key, holder: owner } of keysOf(value)) {
      if (budget <= 0) return;
      let desc;
      try { desc = Object.getOwnPropertyDescriptor(owner, key); } catch { continue; }
      if (!desc) continue;
      let child;
      if (typeof desc.get === 'function') {
        // Touch getters: a lazy getter is a common place to hide behavior that runs on first access.
        budget--;
        try { child = desc.get.call(value); calls.push({ path: `${path}.${key}`, kind: 'get', outcome: 'returned', type: describe(child) }); }
        catch (e) { calls.push({ path: `${path}.${key}`, kind: 'get', outcome: 'threw', error: errName(e) }); continue; }
      } else if ('value' in desc) {
        child = desc.value;
      } else continue;
      await visit(child, value, `${path}.${key}`, depth + 1);
    }
  }

  await visit(root, undefined, '<module>', 0);
  return calls;
}

/** Collapse a call list into the compact summary the program prints. Self-contained (serialized). */
export function summarizeCalls(calls) {
  const outcomes = {};
  for (const c of calls) outcomes[c.outcome] = (outcomes[c.outcome] ?? 0) + 1;
  const paths = [...new Set(calls.map((c) => c.path))];
  return { calls: calls.length, outcomes, paths: paths.slice(0, 60), morePaths: Math.max(0, paths.length - 60) };
}

/**
 * The program source for one package. Pure: same input, same text.
 * @param {string} packageName   attacker-controlled; embedded only as a JSON string literal
 * @param {Partial<typeof TEMPLATE_DEFAULTS>} [overrides]
 * @returns {string}
 */
export function buildTemplateProgram(packageName, overrides = {}) {
  const cfg = { ...TEMPLATE_DEFAULTS, ...overrides, name: String(packageName) };
  // JSON.stringify gives a valid JS literal for any string (quotes, backslashes, newlines and control
  // characters escaped), so a hostile package name cannot break out of it. U+2028/2029 are legal inside a
  // JS string but are line terminators to tools and regexes reading the program; escape them too.
  const literal = JSON.stringify(cfg).replace(/\u2028/g, '\\u2028').replace(/\u2029/g, '\\u2029');
  return `'use strict';
// Generated by TASTER (stage 4, template generator). Runs ONLY inside the sandbox.
const TASTER = ${literal};
const MARKER = ${JSON.stringify(SUMMARY_MARKER)};
const fs = require('node:fs');
${installGuards.toString()}
${loadPackage.toString()}
${exerciseModule.toString()}
${summarizeCalls.toString()}
let loaded = { how: 'pending' };
let calls = [];
let reported = false;
function report(extra) {
  if (reported) return;
  reported = true;
  const summary = { generator: 'template', package: TASTER.name, load: { how: loaded.how, requireError: loaded.requireError, importError: loaded.importError },
    ...summarizeCalls(calls), exitCalls: guards.events.exitCalls, uncaught: guards.events.uncaught.slice(0, 20), ...extra };
  // writeSync, not console.log: the harness exits right after, and an async stdout write could be lost.
  try { fs.writeSync(1, MARKER + JSON.stringify(summary) + '\\n'); } catch {}
}
const guards = installGuards(TASTER, report);
(async () => {
  loaded = await loadPackage(TASTER.name, require, (s) => import(s));
  if (loaded.how !== 'failed') calls = await exerciseModule(loaded.mod, TASTER);
  await new Promise((r) => guards.realSetTimeout(r, TASTER.settleMs)); // real timer: ours, not capped
  report({});
  guards.cancelDeadline();
  guards.realExit(0);
})();
`;
}
