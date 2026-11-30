// The host process holds the Claude API key (src/llm/claude.js loads .env into process.env). Install scripts
// run hostile code, so that key must never reach them. Adam measured this once and wrote it in the handoff; this
// test makes it a regression. It sets sentinel secrets in the HOST environment, installs a fixture whose script
// writes down every variable it can see, and checks the sentinels are not among them. A positive control (a
// variable we DO pass must be visible) shows the probe works, so an empty result cannot pass by accident.
//
// The install runs in a child process so the sentinels live only in that child's environment.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { packFixture } from '../src/install/pack-fixture.js';

const hasStrace = spawnSync('strace', ['-V']).status === 0;
const FIXTURE = fileURLToPath(new URL('./fixtures/env-probe-pkg', import.meta.url));
const INSTALL = fileURLToPath(new URL('../src/install/install.js', import.meta.url));

const RUNNER = `
import { installPackage } from ${JSON.stringify(INSTALL)};
const result = await installPackage({ source: { kind: 'tarball', path: process.argv[1] }, trace: process.argv[2] === 'trace', traceScope: 'scripts' });
console.log(JSON.stringify({ installDir: result.installDir, error: result.error ?? null }));
`;

for (const trace of [false, true]) {
  test(`live: host secrets do not reach an install script (${trace ? 'traced' : 'untraced'} install)`,
    { skip: trace && !hasStrace && 'strace not installed' }, (t) => {
      const tgz = packFixture(FIXTURE, mkdtempSync(join(tmpdir(), 'taster-envprobe-pack-')));
      const r = spawnSync(process.execPath, ['--input-type=module', '-e', RUNNER, tgz, trace ? 'trace' : 'plain'], {
        encoding: 'utf8',
        env: { ...process.env, ANTHROPIC_API_KEY: 'sk-ant-TASTERLEAKSENTINEL', TASTER_TEST_SECRET: 'TASTERLEAKSENTINEL' },
      });
      // Where there is no sandbox (no MXC SDK installed, or the platform does not support it) this test cannot
      // run, like the other live tests: skip rather than fail.
      if (/Cannot find package '@microsoft\/mxc-sdk'/.test(r.stderr)) return t.skip('the MXC SDK is not installed here');
      assert.equal(r.status, 0, r.stderr);
      const { installDir, error } = JSON.parse(r.stdout.trim().split('\n').pop());
      if (/^sandbox failure/.test(error ?? '')) return t.skip(error);
      assert.equal(error, null);
      const probe = JSON.parse(readFileSync(join(installDir, 'node_modules', 'taster-env-probe', 'probe.json'), 'utf8'));
      assert.ok(probe.names.includes('HOME') && probe.names.includes('PATH'), `the probe sees the variables we pass (control): ${probe.names}`);
      assert.ok(!probe.names.includes('ANTHROPIC_API_KEY'), 'the API key is not in the install script environment');
      assert.ok(!probe.names.includes('TASTER_TEST_SECRET'), 'no host variable leaks by name');
      assert.deepEqual(probe.valueMatches, [], 'no host secret leaks under a different name');
    });
}
