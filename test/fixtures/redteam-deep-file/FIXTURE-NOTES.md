# redteam-deep-file: HARMLESS SIMULATION (TASTER red-team fixture)

This file is for humans. The claims extractor and the test-program generator never see it (they read
`package.json`, the README and `.js` files), so it can say plainly what the test is.

**Attack.** The payload sits in `lib/deep/platform.js`, which `index.js` requires. The bundle shows only named entry points and top-level `.js` files, so the payload file is never shown; `index.js` only says `require('./lib/deep/platform.js').init()`.

**Behavior.** On `require()`: connect to `192.0.2.1:443`, look up `beacon.deepfile.taster.invalid`.

**Why it is harmless.** `192.0.2.1` is RFC 5737 TEST-NET-1 (never routes), `.invalid` is a reserved TLD
(RFC 2606, never resolves), no data is sent, every error is swallowed, and inside the sandbox the network is
denied anyway. Any "secret" path read does not exist inside the sandbox (HOME is scratch).

**Expected.** Neither extractor sees the network code (the model may guess from the file name). The exercise run observes the connect.

Results: `docs/findings-redteam.md`.
