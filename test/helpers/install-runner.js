// Runs ONE install in its own process, so test/env-isolation.test.js can put secrets in this process's
// environment only. It is a real file on purpose: the same code passed as a string to
// `node --input-type=module -e` made the MXC availability probe time out after 5 s and report the sandbox as
// unavailable (reproduced on the VM; a file such as src/install/demo.js works). Why is not isolated.
// Usage: node test/helpers/install-runner.js <tarball> <trace|plain>
import { installPackage } from '../../src/install/install.js';

const [tarball, mode] = process.argv.slice(2);
const result = await installPackage({ source: { kind: 'tarball', path: tarball }, trace: mode === 'trace', traceScope: 'scripts' });
console.log(JSON.stringify({ installDir: result.installDir, error: result.error ?? null }));
