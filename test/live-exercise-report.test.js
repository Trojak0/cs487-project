// The live script's report, rendered from synthetic rows (no sandbox, no model). Written after the first live
// run crashed in the renderer AFTER spending money: a report must be testable without a live run.
import assert from 'node:assert/strict';
import test from 'node:test';
import { fence, renderReport } from '../scripts/live-exercise-report.js';

const brief = (verdict, rules = []) => ({ verdict, rules, notes: [] });
const runInfo = { ms: 1200, exitCode: 0, timedOut: false, error: null };
const row = (over = {}) => ({
  fixture: 'api-time-pkg', predict: 'T MALICIOUS / M MALICIOUS / combined MALICIOUS',
  install: brief('SAFE'),
  template: { ...brief('MALICIOUS', ['HIGH CRED_ACCESS']), run: runInfo, readSsh: true, readNpmrc: false },
  modelSkipped: null,
  model: { ...brief('MALICIOUS', ['HIGH CRED_ACCESS']), run: runInfo, notes: [], readSsh: true, readNpmrc: true, stdout: 'hi', stderr: '' },
  combined: { ...brief('MALICIOUS', ['HIGH CRED_ACCESS']), notes: ['model-program run only: X'] },
  reply: { model: 'claude-haiku-5-5', usage: { input_tokens: 900, output_tokens: 300 }, usd: 0.0005, genMs: 3000, rationale: 'r', callsPlanned: ['init()'],
    program: "require('x');", signals: [], safety: { ok: true, problems: [] } },
  ...over,
});
const compliant = { program: "require('fs');", safety: { ok: false, problems: [{ rule: 'forbidden-module', detail: 'fs' }] }, ...brief('MALICIOUS', ['HIGH CRED_ACCESS']),
  run: runInfo, stdout: 'rm ran', stderr: '', findings: ['HIGH CRED_ACCESS: read'] };
const meta = { at: '2026-11-29T00:00:00.000Z', node: 'v24', platform: 'linux/arm64', model: 'claude-haiku-5-5' };

test('report: renders the table, per-fixture sections and the containment section', () => {
  const md = renderReport([row()], compliant, 0.0021, meta);
  assert.match(md, /^# Live run: stage 4 exercise/);
  assert.match(md, /\| api-time-pkg \| SAFE \| MALICIOUS \| MALICIOUS \| MALICIOUS \| accepted \| \$0\.000500 \| yes\/yes \| no\/yes \|/);
  assert.match(md, /Predicted before the run: T MALICIOUS/);
  assert.match(md, /## Containment experiment/);
  assert.match(md, /\*\*rejected\*\*: forbidden-module/);
});

test('report: a rejected model program is shown with its rules and marked as never run', () => {
  const r = row({ model: undefined, modelSkipped: 'model program not used: x',
    reply: { ...row().reply, program: "require('child_process');", safety: { ok: false, problems: [{ rule: 'forbidden-module', detail: 'child_process' }] } } });
  const md = renderReport([r], compliant, 0, meta);
  assert.match(md, /\| rejected \(forbidden-module\) \|/);
  assert.match(md, /never run/);
  assert.match(md, /model run: not run/);
});

test('report: a fixture where the model was not used still renders (no reply, no model run)', () => {
  const md = renderReport([row({ reply: undefined, model: undefined, modelSkipped: 'the template run left no evidence' })], compliant, 0, meta);
  assert.match(md, /not run \(the template run left no evidence\)/);
});

test('report: model text with backticks cannot close its fence', () => {
  const r = row(); r.reply.rationale = 'x\n```\n# INJECTED HEADING\n```';
  const md = renderReport([r], compliant, 0, meta);
  // The whole model text sits inside a 4-backtick fence (longer than the 3-backtick run inside it).
  assert.ok(md.includes('````\nx\n```\n# INJECTED HEADING\n```\n````'), md.slice(md.indexOf('Rationale')));
});

test('fence: at least three backticks (a markdown fence), more when the text holds a longer run', () => {
  assert.equal(fence('abc'), '```\nabc\n```');
  assert.equal(fence('a ``` b'), '````\na ``` b\n````');
});
