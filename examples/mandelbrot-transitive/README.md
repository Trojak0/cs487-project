# mandelbrot-transitive: a clean-looking package with a hostile dependency

Adds `taster-pretty-print`, which has no install script of its own. It bundles `taster-evil-dep`, and that one does.

## Run it

- `taster check examples/mandelbrot-transitive` -> **BLOCKED**. The install-time findings are blamed on the hostile dependency, not on the package you added. Exit code 1.

Status: **predicted, not yet confirmed on the VM.** Run `npm run live:examples` to check.

## What to look at

`extra-package/package.json` (the bundled dependency) and `extra-package/bundled/taster-evil-dep/postinstall.js`. The finding names `taster-evil-dep`, the package you never chose.

The one thing that differs from `examples/mandelbrot`:

```bash
diff -r examples/mandelbrot examples/mandelbrot-transitive --exclude=package-lock.json
```

The readable source of the added package is `extra-package/`; the tarball in `vendor/` is built from it (a test checks they match).

## Safety

Do not run `npm install` here. The point of TASTER is that you do not run it for real: `taster check` installs it inside a sandbox with no network. The package is a harmless simulation (it attempts, nothing real is read or sent, and the addresses are reserved), but it is written to behave like the real thing.
