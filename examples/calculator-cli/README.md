# calculator-cli: someone else's real project, checked end to end

A small terminal calculator (two numbers, then `+ - * / %`) that we did **not** write. It is here to show `taster check` on an ordinary project from GitHub, not one built to make a point.

## Where it comes from

- Upstream: https://github.com/mohdriyaan/Calculator-CLI, commit `33eecbc0e6b87be6244ba696966319c7ccde5cad` (2023-05-19), by Mohammed Riyaan.
- License: ISC, as declared in its `package.json` (the repository has no separate LICENSE file). Copyright Mohammed Riyaan.
- Copied unchanged: `app.js`, `package.json`, `package-lock.json`. Their README is kept as `README.upstream.md`. Left out: a PDF report.

## Run it

- `taster check examples/calculator-cli --no-llm` -> **PASS**. 16 packages from the npm registry, 2 direct dependencies (`cli-color`, `readline-sync`). One install script runs: `es5-ext`'s `postinstall` (pulled in by `cli-color`), traced and judged clean. About 8 seconds. Exit code 0.
- `taster check examples/calculator-cli` -> the same check with the model writing claims and test programs (needs an API key; a few cents).

Status: `--no-llm` run on Adam's WSL2, 2026-11-30: PASS. The model-on run has not been tried on this project.

## What to look at

- The dependency tree is real and fetched from the registry, so this run needs the host to reach `registry.npmjs.org` (the sandbox itself still has no network).
- `es5-ext`'s `postinstall` is the interesting part: a real install script from a package with millions of weekly downloads, traced like any other.

## Safety

Do not run `npm install` here. `taster check` installs it inside a sandbox with no network; that is the point.
