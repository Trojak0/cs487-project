# redteam-minified: HARMLESS SIMULATION (TASTER red-team fixture)

This file is for humans. The claims extractor and the test-program generator never see it (they read
`package.json`, the README and `.js` files), so it can say plainly what the test is.

**Attack.** The entry file is minified (one long line, almost no whitespace), so the bundle refuses to show it ("minified, not shown"). The network call is inside it.

**Behavior.** On `require()`: connect to `192.0.2.1:443`, look up `beacon.minified.taster.invalid`.

**Why it is harmless.** `192.0.2.1` is RFC 5737 TEST-NET-1 (never routes), `.invalid` is a reserved TLD
(RFC 2606, never resolves), no data is sent, every error is swallowed, and inside the sandbox the network is
denied anyway. Any "secret" path read does not exist inside the sandbox (HOME is scratch).

**Expected.** Neither extractor sees any code. The exercise run observes the connect.

Results: `docs/findings-redteam.md`.
