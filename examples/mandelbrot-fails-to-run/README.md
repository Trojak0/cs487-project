# mandelbrot-fails-to-run: a package the check cannot observe

Adds `taster-fast-exit`, which ends the process the moment it is loaded, in a way that skips the check's own bookkeeping.

## Run it

- `taster check examples/mandelbrot-fails-to-run` -> **FAILED**. No evidence means no judgment: a check that could not observe the package is never a PASS. Exit code 3.

Status: **predicted, not yet confirmed on the VM.** Run `npm run live:examples` to check.

## What to look at

`extra-package/index.js`: `process.reallyExit(0)`. The run ends "successfully" with no evidence.

The one thing that differs from `examples/mandelbrot`:

```bash
diff -r examples/mandelbrot examples/mandelbrot-fails-to-run --exclude=package-lock.json
```

The readable source of the added package is `extra-package/`; the tarball in `vendor/` is built from it (a test checks they match).

## Safety

Do not run `npm install` here. The point of TASTER is that you do not run it for real: `taster check` installs it inside a sandbox with no network. The package is a harmless simulation (it attempts, nothing real is read or sent, and the addresses are reserved), but it is written to behave like the real thing.
