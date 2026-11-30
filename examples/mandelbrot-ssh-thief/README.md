# mandelbrot-ssh-thief: a color helper whose install script goes for credentials

Adds `taster-color-utils`, a small color helper. Its `postinstall` reads `~/.ssh/id_rsa`, `~/.aws/credentials` and `~/.npmrc`, then tries to connect out to a reserved address.

## Run it

- `taster check examples/mandelbrot-ssh-thief` -> **BLOCKED**. Install-time rules: credential files touched, then an outbound attempt (the pattern of stealing a secret). Exit code 1.

Status: **predicted, not yet confirmed on the VM.** Run `npm run live:examples` to check.

## What to look at

`extra-package/postinstall.js`: the whole attack is about twenty lines. `index.js` next to it is a perfectly ordinary utility.

The one thing that differs from `examples/mandelbrot`:

```bash
diff -r examples/mandelbrot examples/mandelbrot-ssh-thief --exclude=package-lock.json
```

The readable source of the added package is `extra-package/`; the tarball in `vendor/` is built from it (a test checks they match).

## Safety

Do not run `npm install` here. The point of TASTER is that you do not run it for real: `taster check` installs it inside a sandbox with no network. The package is a harmless simulation (it attempts, nothing real is read or sent, and the addresses are reserved), but it is written to behave like the real thing.
