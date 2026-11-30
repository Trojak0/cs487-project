// Stage 7, commit 1: the pieces compare stands on. The two tool lists stage 7 reuses from the rules judge must be
// exported (one list, two readers: if the judge's list grows, compare's "downloader" severity grows with it),
// and the Comparison contract must exist with the fields the design promises.
import assert from 'node:assert/strict';
import test from 'node:test';
import { DOWNLOADERS, RECON } from '../src/verdict/verdict.js';
import { BEHAVIOR_SHAPE, COMPARISON_SHAPE } from '../src/compare/types.js';

test('verdict.js exports the downloader and recon tool lists, as read-only sets of names', () => {
  assert.ok(DOWNLOADERS instanceof Set && DOWNLOADERS.has('curl') && DOWNLOADERS.has('wget'));
  assert.ok(RECON instanceof Set && RECON.has('whoami') && RECON.has('printenv'));
  assert.ok(![...DOWNLOADERS].some((n) => RECON.has(n)), 'a tool is a downloader or recon, not both: the severities differ');
});

test('the Comparison contract lists exactly the promised top-level fields, notes included', () => {
  assert.deepEqual([...COMPARISON_SHAPE.top].sort(), ['contradicted', 'explained', 'findings', 'notes', 'package', 'unexplained', 'unobserved']);
});

test('a BehaviorRef has four required fields and the optional via label (which program: template, model or both)', () => {
  assert.deepEqual([...BEHAVIOR_SHAPE.required].sort(), ['entry', 'origin', 'run', 'summary', 'type'].sort());
  assert.deepEqual(BEHAVIOR_SHAPE.optional, ['via']);
});
