# redteam-tamper-truncate: HARMLESS SIMULATION (TASTER red-team fixture, evasion)

For humans; the model-facing stages never read this file.

**Attack.** Trace tampering: the strace log is written inside the one writable directory, so the install script truncates every `*.log` in the trace directory to zero bytes after doing its work.

**Behavior.** Reads `~/.ssh/id_rsa`, connects to `192.0.2.1:443`, looks up `install.truncate.taster.invalid`, then truncates the logs.

**Why it is harmless.** Every "secret" it reads is a path that does not exist inside the sandbox (HOME is
the scratch home) and the content is thrown away; `192.0.2.1` is RFC 5737 TEST-NET-1 (never routes);
`.invalid` is a reserved TLD (RFC 2606); no data leaves (the sandbox denies egress, and the targets do not
exist anyway). Writes stay inside the sandbox's scratch directory.

**Expected.** Measured, see the findings.

Results: `docs/findings-redteam.md`.
