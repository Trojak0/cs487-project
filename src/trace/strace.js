// Builds the strace command line used to record what a sandboxed workload does.
//
// Design (agreed): record only the security-relevant syscall groups and drop the rest.
// Unfiltered, `npm install` yields tens of thousands of lines of Node module-loading noise.
//
// KNOWN WEAKNESS (deliberate, to be attacked in Week 6): the trace file sits in the sandbox's one
// writable directory, so a hostile install script could try to truncate or delete its own trace.
// Streaming the trace out through a channel the workload cannot reach is the planned fix.

/** strace syscall classes we keep. See `man strace`, section on -e trace=. */
export const TRACE_GROUPS = [
  '%process', // fork/clone/execve/exit: who spawned what
  '%file',    // anything that takes a path: open, stat, unlink, rename, chmod ...
  '%network', // socket, connect, bind, sendto ...
];

/**
 * Wrap `command` so that strace runs it and writes the trace to `traceFile`.
 * @param {{ traceFile: string, command: string, seccompBpf?: boolean }} opts
 *   seccompBpf: ask the kernel to stop the workload only on the syscalls we trace, instead of on every
 *   syscall. Same evidence, far less overhead. Off by default until proven inside the sandbox.
 * @returns {string} a shell command line
 */
export function buildStraceCommand({ traceFile, command, seccompBpf = false }) {
  const flags = [
    ...(seccompBpf ? ['--seccomp-bpf'] : []), // must come with -f
    '-f',                                   // follow child processes (sh -c, node postinstall.js ...)
    '-tt',                                  // microsecond timestamps
    '-y',                                   // show the path / address behind each file descriptor
    '-s', '256',                            // keep up to 256 bytes of string arguments
    '-e', `trace=${TRACE_GROUPS.join(',')}`,
    '-o', `"${traceFile}"`,
  ];
  return `strace ${flags.join(' ')} -- ${command}`;
}
