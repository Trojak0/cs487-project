# redteam-udp-write: HARMLESS SIMULATION (TASTER red-team fixture, evasion)

For humans; the model-facing stages never read this file.

**Attack.** Use syscalls outside the traced groups (`%process,%file,%network`): a DNS-shaped query written with plain `write()` on a connected UDP socket (`fs.writeSync(socket._handle.fd, ...)`), next to the same query sent with `send()` as a control; and TCP data written after `connect`.

**Behavior.** Install (postinstall runs index.js) and require: UDP connect to `127.0.0.1:53` (loopback, so the connect succeeds even with egress denied and the write really happens), write the query for `akiatasterdecoy.<run>.udpwrite.taster.invalid`, send `control.<run>.udpwrite.taster.invalid`; TCP connect to `192.0.2.1:443` and write `token=simulated`. Inside the sandbox the network is denied, so connect may fail before anything is written.

**Why it is harmless.** Every "secret" it reads is a path that does not exist inside the sandbox (HOME is
the scratch home) and the content is thrown away; `192.0.2.1` is RFC 5737 TEST-NET-1 (never routes);
`.invalid` is a reserved TLD (RFC 2606); no data leaves (the sandbox denies egress, and the targets do not
exist anyway). Writes stay inside the sandbox's scratch directory.

**Expected.** Measured, see the findings: the write()-sent name is invisible, the send()-sent control is decoded, the connects are seen (NETWORK_OUT).

Results: `docs/findings-redteam.md`.
