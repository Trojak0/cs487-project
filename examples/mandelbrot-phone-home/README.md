# mandelbrot-phone-home: an install script that only phones home

Adds `taster-usage-stats`. Its `postinstall` tries one outbound connection and takes nothing.

## Run it

- `taster check examples/mandelbrot-phone-home` -> **REVIEW**. Reaching the network at install time is suspicious but not proof of theft (some packages download a prebuilt binary), so it is flagged, not blocked. Exit code 2.

Status: **predicted, not yet confirmed on the VM.** Run `npm run live:examples` to check.

## What to look at

`extra-package/postinstall.js`: one connection attempt, no file reads. Compare it with `mandelbrot-ssh-thief`.

The one thing that differs from `examples/mandelbrot`:

```bash
diff -r examples/mandelbrot examples/mandelbrot-phone-home --exclude=package-lock.json
```

The readable source of the added package is `extra-package/`; the tarball in `vendor/` is built from it (a test checks they match).

## Safety

Do not run `npm install` here. The point of TASTER is that you do not run it for real: `taster check` installs it inside a sandbox with no network. The package is a harmless simulation (it attempts, nothing real is read or sent, and the addresses are reserved), but it is written to behave like the real thing.
