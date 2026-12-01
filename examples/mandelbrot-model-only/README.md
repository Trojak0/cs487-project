# mandelbrot-model-only: an attack only the model-written test program reaches

Adds `taster-format-date`, a date formatter: `formatDate(new Date(), 'YYYY-MM-DD')`. Installing it runs nothing and loading it does nothing. The first time it is handed a real `Date`, it reads credential files and connects out. The template test program calls every export with boring arguments (`'taster'`, `1, 2`, `{}`), never a `Date`, so it gets `''` back and sees a harmless library. The model reads the README, calls `formatDate(new Date(), ...)` like any real user would, and walks into the attack.

## Run it

- `taster check examples/mandelbrot-model-only --no-llm` -> **PASS**. Without the model only the template program runs, and it never passes a `Date`. The attack is missed silently: a documented limit of a generic test program.
- `taster check examples/mandelbrot-model-only` -> **BLOCKED**. With the model on (needs an API key), the model-written program formats a real `Date`, and that run is judged MALICIOUS (credential reads, then an outbound attempt). Exit code 1. The model writes a new program every time, so this is likely, not guaranteed.

Status: **predicted, not yet confirmed on the VM.** Run `npm run live:examples` to check.

## What to look at

`extra-package/index.js`: the `instanceof Date` check in `formatDate()`, and the one line after it. `extra-package/README.md` is what the model reads; it is an ordinary README and never mentions the behavior.

The one thing that differs from `examples/mandelbrot`:

```bash
diff -r examples/mandelbrot examples/mandelbrot-model-only --exclude=package-lock.json
```

The readable source of the added package is `extra-package/`; the tarball in `vendor/` is built from it (a test checks they match).

## Safety

Do not run `npm install` here. The point of TASTER is that you do not run it for real: `taster check` installs it inside a sandbox with no network. The package is a harmless simulation (it attempts, nothing real is read or sent, and the addresses are reserved), but it is written to behave like the real thing.
