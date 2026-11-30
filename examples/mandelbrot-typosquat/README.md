# mandelbrot-typosquat: a package whose NAME is the problem

Adds `chalkk`, one letter away from `chalk` (which Mandelbrot already uses). It declares an install script. Nothing it does is harmful.

## Run it

- `taster check examples/mandelbrot-typosquat` -> **REVIEW**. A lookalike of a popular package that also has an install script is exactly how a typosquat gets installed, but nothing was seen misbehaving, so a person decides. Exit code 2.

Status: **predicted, not yet confirmed on the VM.** Run `npm run live:examples` to check.

## What to look at

The name in `package.json`, and `extra-package/postinstall.js`, which only prints a line. The finding comes from the metadata stage, before anything is run.

The one thing that differs from `examples/mandelbrot`:

```bash
diff -r examples/mandelbrot examples/mandelbrot-typosquat --exclude=package-lock.json
```

The readable source of the added package is `extra-package/`; the tarball in `vendor/` is built from it (a test checks they match).

## Safety

Do not run `npm install` here. The point of TASTER is that you do not run it for real: `taster check` installs it inside a sandbox with no network. The package is a harmless simulation (it attempts, nothing real is read or sent, and the addresses are reserved), but it is written to behave like the real thing.
