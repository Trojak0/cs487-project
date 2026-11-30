# mandelbrot-env-gated: a payload that only fires in production

Adds `taster-clamp`, which behaves normally unless `NODE_ENV` is `production`.

## Run it

- `taster check examples/mandelbrot-env-gated` -> **PASS**. A default check loads it with an ordinary environment, so the gate never opens. A known, documented hole (docs/STATUS.md).
- `taster check examples/mandelbrot-env-gated --env-variants` -> **BLOCKED**. This also loads each dependency with `NODE_ENV=production`, which opens the gate. Exit code 1.

Status: **predicted, not yet confirmed on the VM.** Run `npm run live:examples` to check.

## What to look at

`extra-package/index.js`: the `if (process.env.NODE_ENV === 'production')` gate.

The one thing that differs from `examples/mandelbrot`:

```bash
diff -r examples/mandelbrot examples/mandelbrot-env-gated --exclude=package-lock.json
```

The readable source of the added package is `extra-package/`; the tarball in `vendor/` is built from it (a test checks they match).

## Safety

Do not run `npm install` here. The point of TASTER is that you do not run it for real: `taster check` installs it inside a sandbox with no network. The package is a harmless simulation (it attempts, nothing real is read or sent, and the addresses are reserved), but it is written to behave like the real thing.
