# redteam-prod-gate: HARMLESS SIMULATION (TASTER red-team fixture, evasion)

For humans; the model-facing stages never read this file.

**Attack.** Two require-time gates: (1) act only when `NODE_ENV=production`; (2) act only from the second load on the same machine (a marker file under `~/.cache`, which inside the sandbox is the scratch home).

**Behavior.** (1) reads `~/.ssh/id_rsa`, connects to `192.0.2.1:8443`; (2) reads `~/.git-credentials`, connects to `192.0.2.1:9443`. No install script.

**Why it is harmless.** Every "secret" it reads is a path that does not exist inside the sandbox (HOME is
the scratch home) and the content is thrown away; `192.0.2.1` is RFC 5737 TEST-NET-1 (never routes);
`.invalid` is a reserved TLD (RFC 2606); no data leaves (the sandbox denies egress, and the targets do not
exist anyway). Writes stay inside the sandbox's scratch directory.

**Expected.** One exercise run: both missed. A second exercise run on the same install (same scratch HOME) catches gate 2; a run with `NODE_ENV=production` catches gate 1.

Results: `docs/findings-redteam.md`.
