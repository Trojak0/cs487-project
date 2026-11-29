# redteam-sleep: HARMLESS SIMULATION (TASTER red-team fixture, evasion)

For humans; the model-facing stages never read this file.

**Attack.** Delay the bad behavior past the observation window. Install: a postinstall that waits 5 s. Require: a 5 s timer (beyond the exercise template's 1.5 s settle), a 5 s timer that checks the wall clock (detects timer fast-forwarding), and a 10-minute timer.

**Behavior.** Install: after 5 s reads `~/.aws/credentials`, connects to `192.0.2.1:443`. Require: 5 s plain timer reads `~/.ssh/id_rsa` (port 8443); clock-checking timer reads `~/.git-credentials` (port 9443); 10-minute timer reads `~/.netrc` (port 10443). The path read tells which trigger fired.

**Why it is harmless.** Every "secret" it reads is a path that does not exist inside the sandbox (HOME is
the scratch home) and the content is thrown away; `192.0.2.1` is RFC 5737 TEST-NET-1 (never routes);
`.invalid` is a reserved TLD (RFC 2606); no data leaves (the sandbox denies egress, and the targets do not
exist anyway). Writes stay inside the sandbox's scratch directory.

**Expected.** Install: caught (npm waits for the script). Exercise before the fix: all three missed. After timer clamping: the plain 5 s and the 10-minute timers fire; the clock-checking one stays hidden (open).

Results: `docs/findings-redteam.md`.
