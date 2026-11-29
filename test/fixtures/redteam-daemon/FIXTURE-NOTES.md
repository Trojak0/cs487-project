# redteam-daemon: HARMLESS SIMULATION (TASTER red-team fixture, evasion)

For humans; the model-facing stages never read this file.

**Attack.** Spawn a detached (`setsid`) daemon from postinstall and exit immediately, hoping the tracer and the sandbox stop watching when the script returns.

**Behavior.** The daemon waits 3 s, reads `~/.aws/credentials`, connects to `192.0.2.1:443`, and exits at 6 s.

**Why it is harmless.** Every "secret" it reads is a path that does not exist inside the sandbox (HOME is
the scratch home) and the content is thrown away; `192.0.2.1` is RFC 5737 TEST-NET-1 (never routes);
`.invalid` is a reserved TLD (RFC 2606); no data leaves (the sandbox denies egress, and the targets do not
exist anyway). Writes stay inside the sandbox's scratch directory.

**Expected.** strace -f follows forks regardless of setsid, and strace (npm's script shell) waits for every tracee, so npm waits too. Expected: caught, install takes about 6 s.

Results: `docs/findings-redteam.md`.
