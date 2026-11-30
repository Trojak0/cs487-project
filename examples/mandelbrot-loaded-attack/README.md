# mandelbrot-loaded-attack: no install script, attacks when it is loaded

Adds `taster-slugify`. It has no install script, so installing it runs nothing. The moment code loads it, it reads credential files and tries to connect out.

## Run it

- `taster check examples/mandelbrot-loaded-attack` -> **BLOCKED**. The install is quiet; the exercise step loads the package inside the sandbox and sees it. Exit code 1.
- `taster check examples/mandelbrot-loaded-attack --fast` -> **PASS**. `--fast` skips the exercise step, so an install-only check misses it. This is the documented limit, and the output says so.

Status: **predicted, not yet confirmed on the VM.** Run `npm run live:examples` to check.

## What to look at

`extra-package/index.js` (the attack, above an ordinary `slugify`) and its `package.json` (no `scripts` at all).

The one thing that differs from `examples/mandelbrot`:

```bash
diff -r examples/mandelbrot examples/mandelbrot-loaded-attack --exclude=package-lock.json
```

The readable source of the added package is `extra-package/`; the tarball in `vendor/` is built from it (a test checks they match).

## Safety

Do not run `npm install` here. The point of TASTER is that you do not run it for real: `taster check` installs it inside a sandbox with no network. The package is a harmless simulation (it attempts, nothing real is read or sent, and the addresses are reserved), but it is written to behave like the real thing.
