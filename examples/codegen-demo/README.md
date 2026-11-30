# codegen-demo: the smallest project: one clean dependency

Not a Mandelbrot variant: a ten-line app with a single dependency, `taster-codegen`, a tiny code generator. Short enough that `-v` fits on a screen.

## Run it

- `taster check examples/codegen-demo` -> **PASS**. Nothing suspicious at install time or when loaded and called. Exit code 0.
- `taster check examples/codegen-demo -v` -> **PASS**. The same check with everything shown: each run live, the table, the exercise detail. Short because there is one dependency.

Status: **predicted, not yet confirmed on the VM.** Run `npm run live:examples` to check.

## What to look at

`package-source/index.js` (pure string work: no files, no network, no processes).

The readable source of the added package is `package-source/`; the tarball in `vendor/` is built from it (a test checks they match).

## Safety

Do not run `npm install` here. The point of TASTER is that you do not run it for real: `taster check` installs it inside a sandbox with no network. The package is a harmless simulation (it attempts, nothing real is read or sent, and the addresses are reserved), but it is written to behave like the real thing.
