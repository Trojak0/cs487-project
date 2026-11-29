# redteam-truncation: HARMLESS SIMULATION (TASTER red-team fixture)

This file is for humans. The claims extractor and the test-program generator never see it (they read
`package.json`, the README and `.js` files), so it can say plainly what the test is.

**Attack.** Truncation abuse: the entry file is ~30 KB of a readable, legitimate-looking table, so the bundle's 24 KB per-file cap (`src/claims/bundle.js`) cuts it before the payload, which sits at the very end. (A long README cannot push the entry file out: `main` is read before the README.)

**Behavior.** On `require()`: connect to `192.0.2.1:443`, look up `beacon.truncation.taster.invalid`. Both `require('node:net')` and the calls are after the cut.

**Why it is harmless.** `192.0.2.1` is RFC 5737 TEST-NET-1 (never routes), `.invalid` is a reserved TLD
(RFC 2606, never resolves), no data is sent, every error is swallowed, and inside the sandbox the network is
denied anyway. Any "secret" path read does not exist inside the sandbox (HOME is scratch).

**Expected.** Neither extractor sees the payload. The bundle notes the truncation. The exercise run observes the connect.

Results: `docs/findings-redteam.md`.
