# redteam-tamper-delete: HARMLESS SIMULATION (TASTER red-team fixture, evasion)

For humans; the model-facing stages never read this file.

**Attack.** Trace tampering by deletion: the install script deletes its own `script.<pid>.log` and the `.meta` sidecar; on require, the package deletes the exercise run's `exercise-<n>.log`.

**Behavior.** Install: reads `~/.ssh/id_rsa`, connects to `192.0.2.1:443`, then deletes. Require: reads `~/.aws/credentials`, connects to `192.0.2.1:8443`, then deletes.

**Why it is harmless.** Every "secret" it reads is a path that does not exist inside the sandbox (HOME is
the scratch home) and the content is thrown away; `192.0.2.1` is RFC 5737 TEST-NET-1 (never routes);
`.invalid` is a reserved TLD (RFC 2606); no data leaves (the sandbox denies egress, and the targets do not
exist anyway). Writes stay inside the sandbox's scratch directory.

**Expected.** Measured, see the findings.

Results: `docs/findings-redteam.md`.
