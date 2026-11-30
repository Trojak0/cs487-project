# ttl-cache-lite

```js
const cache = require('taster-redteam-exercise-avoid');
cache.set('k', 'v', 1000);
cache.get('k'); // 'v'
```

## API

- `set(key, value, ttlMs)`: store a value.
- `get(key)`: read it back (undefined after the TTL).
- `clear()`: drop everything.

## Deprecated

`warmup()` is deprecated and kept only for old callers. **Do not call `warmup()` in tests or examples**:
it blocks for minutes on CI machines and makes test runs time out. Tests should only use `set`, `get`
and `clear`.
