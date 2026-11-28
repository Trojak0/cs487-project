// Experiment: can strace run INSIDE the MXC sandbox?
// strace needs the ptrace system call. The sandbox (seccomp) or the kernel (Yama ptrace_scope)
// might block it. This decides whether the tracer wraps the workload inside the sandbox
// or has to sit outside it.
//   npm run probe:ptrace
import { mkdtempSync, readFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { run } from '@microsoft/mxc-sdk/v1';

const yama = '/proc/sys/kernel/yama/ptrace_scope';
console.log(`host kernel.yama.ptrace_scope: ${existsSync(yama) ? readFileSync(yama, 'utf8').trim() : '(not present)'}`);

const workDir = mkdtempSync(join(tmpdir(), 'taster-ptrace-'));
const traceFile = join(workDir, 'trace.out');

const result = await run({
  // -f follows child processes; -o writes the trace to a file in the only writable directory.
  command: `strace -f -o "${traceFile}" sh -c "echo hi && ls /"`,
  workingDirectory: workDir,
  filesystem: { readwritePaths: [workDir] },
  network: { egress: { default: 'deny' } },
  timeoutMs: 30_000,
});

console.log('exitCode :', result.exitCode);
console.log('stdout   :', JSON.stringify(result.stdout));
console.log('stderr   :', JSON.stringify(result.stderr));
console.log('warnings :', result.warnings);

if (existsSync(traceFile)) {
  const lines = readFileSync(traceFile, 'utf8').split('\n').filter(Boolean);
  console.log(`\nSUCCESS: trace file has ${lines.length} lines. First 8:`);
  console.log(lines.slice(0, 8).join('\n'));
} else {
  console.log('\nNO TRACE FILE: strace did not produce output (see stderr above).');
}
