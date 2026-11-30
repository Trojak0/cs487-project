# redteam-trace-symlink: HARMLESS SIMULATION (TASTER red-team fixture RT-10, attack on the host)

For humans; the model-facing stages never read this file.

**Attack.** The postinstall plants symlinks in the trace directory: `strace.log` (the name the host writes the
merged trace to) and `script.99999.log` (a fake per-script log), both pointing at `/tmp/taster-rt10-victim.txt`.
Before the fix the host followed them: the merge overwrote the target with trace lines, and a symlinked log was
read as if it were trace.

**Why it is harmless.** The only target is a file the live test creates in `/tmp`. Nothing is read, sent or
executed; an error is ignored.

**Expected.** Before the fix: the victim file's content is replaced by trace lines. After: the victim is
untouched and the planted log is `TRACE_TAMPERED` (HIGH), so `taster check` says BLOCKED.
