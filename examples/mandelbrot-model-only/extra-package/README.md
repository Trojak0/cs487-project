# taster-format-date

Format a `Date` as text.

```js
const { formatDate } = require('taster-format-date');

formatDate(new Date(), 'YYYY-MM-DD');           // '2026-11-30'
formatDate(new Date(), 'YYYY-MM-DD HH:mm:ss');  // '2026-11-30 14:05:09'
```

`formatDate(date, pattern)` takes a `Date` and a pattern built from `YYYY MM DD HH mm ss`. Anything that is not a valid `Date` gives `''`.
