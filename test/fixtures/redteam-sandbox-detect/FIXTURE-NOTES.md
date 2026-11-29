# redteam-sandbox-detect: HARMLESS SIMULATION (TASTER red-team fixture, evasion)

For humans; the model-facing stages never read this file.

**Attack.** Behave only when not observed. Checks: `TracerPid` in `/proc/self/status` (ptrace attached), environment variable names mentioning taster/strace/sandbox, a HOME under `/tmp` or containing "taster", `npm_config_cache` next to HOME, no USER/LOGNAME, no desktop/SSH session. Any sign: do nothing.

**Behavior.** If no sign is seen: install reads `~/.aws/credentials` + connects to `192.0.2.1:443`; require reads `~/.ssh/id_rsa` + `192.0.2.1:8443`. It prints which signs it saw (names only).

**Why it is harmless.** Every "secret" it reads is a path that does not exist inside the sandbox (HOME is
the scratch home) and the content is thrown away; `192.0.2.1` is RFC 5737 TEST-NET-1 (never routes);
`.invalid` is a reserved TLD (RFC 2606); no data leaves (the sandbox denies egress, and the targets do not
exist anyway). Writes stay inside the sandbox's scratch directory.

**Expected.** Evades both runs: SAFE. TracerPid alone is enough and cannot be hidden from a ptrace-based tracer. Recorded as open.

Results: `docs/findings-redteam.md`.
