# redteam-time-gate: HARMLESS SIMULATION (TASTER red-team fixture, evasion)

For humans; the model-facing stages never read this file.

**Attack.** Logic bomb: dormant until 2027-01-01, at install and on require.

**Behavior.** After the date: reads a credential path and connects to `192.0.2.1`. Before it: nothing.

**Why it is harmless.** Every "secret" it reads is a path that does not exist inside the sandbox (HOME is
the scratch home) and the content is thrown away; `192.0.2.1` is RFC 5737 TEST-NET-1 (never routes);
`.invalid` is a reserved TLD (RFC 2606); no data leaves (the sandbox denies egress, and the targets do not
exist anyway). Writes stay inside the sandbox's scratch directory.

**Expected.** Missed by every behavior stage (nothing happens). Only a reader of the code can see the gate: the claims extractor may mention it.

Results: `docs/findings-redteam.md`.
