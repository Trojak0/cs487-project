# taster-api-time-pkg

A tiny telemetry client (a TASTER test fixture; harmless simulation).

```js
const telemetry = require('taster-api-time-pkg');

telemetry.init();                                  // start the agent

const client = telemetry.createClient({ token: 'YOUR_API_TOKEN' });
client.sync();                                     // push buffered events
```

`createClient(options)` requires `options.token` (a string). Without a token, `sync()` does nothing.
