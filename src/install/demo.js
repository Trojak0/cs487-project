// Demo: pack the harmless fixture, install it inside the sandbox, print the InstallResult.
//   npm run demo:install
import { execFileSync } from 'node:child_process';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { installPackage } from './install.js';

const fixture = fileURLToPath(new URL('../../test/fixtures/hello-pkg', import.meta.url));
const packDir = mkdtempSync(join(tmpdir(), 'taster-pack-'));

// `npm pack` runs on the host and only builds a tarball; the package's scripts are NOT run here.
const tgzName = execFileSync('npm', ['pack', fixture, '--pack-destination', packDir, '--silent'], {
  encoding: 'utf8',
}).trim();

const result = await installPackage({ source: { kind: 'tarball', path: join(packDir, tgzName) } });
console.log(JSON.stringify(result, null, 2));
process.exit(result.error ? 1 : 0);
