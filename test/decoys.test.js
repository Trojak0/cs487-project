// Decoy credentials (red-team finding RT-6). Reading an environment variable is not a syscall, so strace
// cannot see malware check for a token, and the sandbox holds no secrets on purpose. Malware that only acts
// where there is something to steal (redteam-env-gate) therefore did nothing and was judged SAFE. Install
// scripts now get obviously fake credentials through the script-shell wrapper, so such malware acts, and the
// trace shows what it does. npm itself never sees them: they are exported inside the wrapper, per script.
import assert from 'node:assert/strict';
import { chmodSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import test from 'node:test';
import { DECOY_ENV } from '../src/trace/decoys.js';
import { buildScriptShellWrapper } from '../src/trace/strace.js';

const NAMES = ['AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY', 'GITHUB_TOKEN', 'NPM_TOKEN'];

test('every decoy is obviously fake and needs no shell quoting', () => {
  for (const name of NAMES) {
    assert.ok(DECOY_ENV[name], `${name} is seeded`);
    assert.match(DECOY_ENV[name], /TASTERDECOY/i, `${name} carries the decoy marker`);
    assert.match(DECOY_ENV[name], /^[A-Za-z0-9_-]+$/, `${name} is plain words, so the wrapper can export it unquoted`);
  }
  assert.ok(Object.isFrozen(DECOY_ENV));
});

test('the decoys keep the shape of the real credentials, because stealers match on shape', () => {
  assert.match(DECOY_ENV.AWS_ACCESS_KEY_ID, /^AKIA[A-Z0-9]{16}$/);
  assert.match(DECOY_ENV.GITHUB_TOKEN, /^ghp_/);
  assert.match(DECOY_ENV.NPM_TOKEN, /^npm_/);
  assert.ok(DECOY_ENV.AWS_SECRET_ACCESS_KEY.length > 8);
});

test('the wrapper exports every decoy, after it records the sidecar and before it hands over to strace', () => {
  const text = buildScriptShellWrapper();
  const meta = text.indexOf('script.$$.meta');
  const exec = text.indexOf('exec strace');
  for (const name of NAMES) {
    const at = text.indexOf(`export ${name}=${DECOY_ENV[name]}`);
    assert.ok(at > meta && at < exec, `${name} is exported between the sidecar write and the exec`);
  }
});

const hasStrace = spawnSync('strace', ['-V']).status === 0;
test('live: a script under the wrapper sees the decoy credentials', { skip: !hasStrace && 'strace not installed' }, (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'taster-decoy-'));
  const wrapper = join(dir, 'traced-sh');
  writeFileSync(wrapper, buildScriptShellWrapper({ seccompBpf: false }));
  chmodSync(wrapper, 0o755);
  const env = { PATH: process.env.PATH, TASTER_TRACE_DIR: dir, npm_package_name: 'p', npm_lifecycle_event: 'postinstall' };
  const r = spawnSync(wrapper, ['-c', 'printf "%s|%s" "$AWS_ACCESS_KEY_ID" "$NPM_TOKEN"'], { env, encoding: 'utf8' });
  if (r.status !== 0) return t.skip(`strace cannot trace here: ${String(r.stderr).slice(0, 80)}`);
  assert.equal(r.stdout, `${DECOY_ENV.AWS_ACCESS_KEY_ID}|${DECOY_ENV.NPM_TOKEN}`);
});
