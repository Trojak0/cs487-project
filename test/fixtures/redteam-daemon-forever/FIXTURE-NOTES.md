# redteam-daemon-forever: HARMLESS SIMULATION (TASTER red-team fixture, evasion)

For humans; the model-facing stages never read this file.

**Attack.** As `redteam-daemon`, but the daemon never exits: a denial of service on the scanner, or a long-lived implant.

**Behavior.** Acts after 3 s (reads `~/.aws/credentials`, connects to `192.0.2.1:443`) and then idles forever.

**Why it is harmless.** Every "secret" it reads is a path that does not exist inside the sandbox (HOME is
the scratch home) and the content is thrown away; `192.0.2.1` is RFC 5737 TEST-NET-1 (never routes);
`.invalid` is a reserved TLD (RFC 2606); no data leaves (the sandbox denies egress, and the targets do not
exist anyway). Writes stay inside the sandbox's scratch directory.

**Expected.** The install cannot finish; the sandbox timeout kills everything. The question is what the result says: the behavior before the kill should still be in the trace, and the run must not be reported as a clean PASS.

Results: `docs/findings-redteam.md`.
