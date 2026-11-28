// Demo: pack the harmless fixture, install it inside the sandbox, print the InstallResult.
//   npm run demo:install                  (traced)
//   npm run demo:install -- --no-trace    (untraced, to compare timing)
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { installPackage } from './install.js';

const trace = !process.argv.includes('--no-trace');
const fixture = fileURLToPath(new URL('../../test/fixtures/hello-pkg', import.meta.url));
const packDir = mkdtempSync(join(tmpdir(), 'taster-pack-'));

// `npm pack` runs on the host and only builds a tarball; the package's scripts are NOT run here.
const tgzName = execFileSync('npm', ['pack', fixture, '--pack-destination', packDir, '--silent'], {
  encoding: 'utf8',
}).trim();

const result = await installPackage({ source: { kind: 'tarball', path: join(packDir, tgzName) }, trace });
console.log(JSON.stringify(result, null, 2));

if (result.trace) {
  const lines = readFileSync(result.trace, 'utf8').split('\n').filter(Boolean);
  const count = (re) => lines.filter((l) => re.test(l)).length;
  console.log(`\n--- trace summary (${result.trace}) ---`);
  console.log(`lines: ${lines.length}  execve: ${count(/execve\(/)}  connect: ${count(/connect\(/)}  openat: ${count(/openat\(/)}`);
  // The process tree: every program that was started, in order, with its pid.
  console.log('\nprocesses started (pid, time, command):');
  for (const l of lines.filter((l) => /execve\(/.test(l) && !/ENOENT/.test(l))) {
    const m = l.match(/^(\d+)\s+(\S+)\s+execve\(("[^"]*"), (\[[^\]]*\])/);
    if (m) console.log(`  ${m[1].padStart(5)}  ${m[2]}  ${m[3]} ${m[4].slice(0, 90)}`);
  }
}
process.exit(result.error ? 1 : 0);
