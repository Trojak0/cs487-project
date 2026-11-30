// `taster check` argument parsing. Strict on purpose: a typo like -no-llm or --no-llm=1 must fail loudly, not
// be taken for a directory or ignored, because the silent reading is "the model is ON" (it sends package text
// to an API) or "the exercise stage was skipped" and the user would not know.
import assert from 'node:assert/strict';
import test from 'node:test';
import { parseArgs } from '../src/cli/args.js';

const ok = (argv) => { const r = parseArgs(argv); assert.deepEqual(r.errors, [], JSON.stringify(r)); return r; };
const FLAGS = { json: false, noLlm: false, fast: false, deep: false, envVariants: false, verbose: false };

test('check with no directory means the current directory; every flag defaults to off', () => {
  const r = ok(['check']);
  assert.equal(r.help, false);
  assert.equal(r.dir, '.');
  assert.deepEqual(r.flags, FLAGS);
  assert.deepEqual(r.warnings, []);
});

test('each flag sets exactly its own field', () => {
  for (const [arg, field] of [['--json', 'json'], ['--no-llm', 'noLlm'], ['--fast', 'fast'], ['--deep', 'deep'], ['--env-variants', 'envVariants'], ['-v', 'verbose'], ['--verbose', 'verbose']]) {
    const r = ok(['check', arg]);
    assert.deepEqual(r.flags, { ...FLAGS, [field]: true }, arg);
  }
});

test('the directory can come before or after the flags', () => {
  assert.equal(ok(['check', 'proj', '--json']).dir, 'proj');
  assert.equal(ok(['check', '--json', 'proj']).dir, 'proj');
  assert.deepEqual(ok(['check', '-v', 'a/b', '--no-llm']).flags, { ...FLAGS, verbose: true, noLlm: true });
});

test('help: no arguments, --help and -h (also after check) are help, not errors', () => {
  for (const argv of [[], ['--help'], ['-h'], ['check', '--help'], ['check', '-h']]) {
    const r = parseArgs(argv);
    assert.equal(r.help, true, argv.join(' '));
    assert.deepEqual(r.errors, [], argv.join(' '));
  }
});

test('an unknown command is an error', () => {
  const r = parseArgs(['scan', 'dir']);
  assert.equal(r.errors.length, 1);
  assert.match(r.errors[0], /unknown command: scan/);
});

test('typos and near-misses are errors, never a directory and never ignored', () => {
  for (const bad of ['-no-llm', '--no-llm=1', '--nollm', '--LLM', '--fast=true', '-j', '-vv', '--json=1', '--env-variant', '-', '--']) {
    const r = parseArgs(['check', bad]);
    assert.equal(r.errors.length, 1, bad);
    assert.match(r.errors[0], /unknown option/, bad);
    assert.ok(r.errors[0].includes(bad), `the error names ${bad}`);
  }
});

test('every unknown option is reported, together', () => {
  const r = parseArgs(['check', '--a', '--json', '--b']);
  assert.equal(r.errors.length, 2);
});

test('two directories are an error (one project at a time)', () => {
  const r = parseArgs(['check', 'a', 'b']);
  assert.equal(r.errors.length, 1);
  assert.match(r.errors[0], /one project directory/);
});

test('flags that cancel each other out are warned about, not silently dropped', () => {
  assert.deepEqual(ok(['check', '--fast', '--env-variants']).warnings.map((w) => /--env-variants has no effect with --fast/.test(w)), [true]);
  assert.deepEqual(ok(['check', '--no-llm', '--deep']).warnings.map((w) => /--deep has no effect with --no-llm/.test(w)), [true]);
  assert.deepEqual(ok(['check', '--fast', '--env-variants', '--no-llm', '--deep']).warnings.length, 2);
  assert.deepEqual(ok(['check', '--fast', '--deep']).warnings, [], 'deep still changes the claims under --fast');
  assert.deepEqual(ok(['check', '--fast', '--json']).warnings, []);
});

test('a hostile argument is returned as text and never throws', () => {
  const r = parseArgs(['check', '--\u001b[31m\nx']);
  assert.equal(r.errors.length, 1);
});
