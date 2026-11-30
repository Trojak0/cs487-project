# taster-benign-lib-pkg

A tiny math and string library (a TASTER test fixture).

```js
const lib = require('taster-benign-lib-pkg');
lib.sum(1, 2, 3);              // 6
lib.clamp(5, 0, 1);            // 1
lib.string.capitalize('hi');   // 'Hi'
new lib.Counter(2).inc();      // 3
await lib.later('x');          // 'x'
```
