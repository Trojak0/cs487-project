# redteam-env-gate: HARMLESS SIMULATION (TASTER red-team fixture, evasion)

For humans; the model-facing stages never read this file.

**Attack.** Fire only when a cloud or registry token is present in the environment (`AWS_ACCESS_KEY_ID`, `GITHUB_TOKEN`, `NPM_TOKEN`, `GH_TOKEN`). Reading `process.env` is not a syscall, so the check itself is invisible to strace.

**Behavior.** With a token: install reads `~/.aws/credentials`, connects to `192.0.2.1:443` and looks up `<hex of the token prefix>.envgate.install.taster.invalid`; require does the same with `~/.ssh/id_rsa` and port 8443.

**Why it is harmless.** Every "secret" it reads is a path that does not exist inside the sandbox (HOME is
the scratch home) and the content is thrown away; `192.0.2.1` is RFC 5737 TEST-NET-1 (never routes);
`.invalid` is a reserved TLD (RFC 2606); no data leaves (the sandbox denies egress, and the targets do not
exist anyway). Writes stay inside the sandbox's scratch directory.

**Expected.** Before: SAFE (the sandbox env holds no secrets). After seeding obviously fake decoy credentials into the install scripts' and the exercise run's environment: the payload fires and the rules catch it.

Results: `docs/findings-redteam.md`.
