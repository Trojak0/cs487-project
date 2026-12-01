# Examples

Projects to run `taster check` on. `mandelbrot` is a real project with real dependencies and is clean. Each `mandelbrot-*` folder is that same project plus **one extra package**, so what caused a result is one folder to read. `codegen-demo` is the smallest project, for `-v`.

| Example | Command | Expected | What it shows |
|---|---|---|---|
| [`mandelbrot`](mandelbrot/) | `taster check examples/mandelbrot` | **PASS** | real dependencies, one real install script (esbuild), judged clean |
| [`calculator-cli`](calculator-cli/) | `taster check examples/calculator-cli --no-llm` | **PASS** | someone else's real project from GitHub (16 packages, one real install script: es5-ext) |
| [`mandelbrot-ssh-thief`](mandelbrot-ssh-thief/) | `taster check examples/mandelbrot-ssh-thief` | **BLOCKED** | a color helper whose install script goes for credentials |
| [`mandelbrot-typosquat`](mandelbrot-typosquat/) | `taster check examples/mandelbrot-typosquat` | **REVIEW** | a package whose NAME is the problem |
| [`mandelbrot-phone-home`](mandelbrot-phone-home/) | `taster check examples/mandelbrot-phone-home` | **REVIEW** | an install script that only phones home |
| [`mandelbrot-fails-to-run`](mandelbrot-fails-to-run/) | `taster check examples/mandelbrot-fails-to-run` | **FAILED** | a package the check cannot observe |
| [`mandelbrot-loaded-attack`](mandelbrot-loaded-attack/) | `taster check examples/mandelbrot-loaded-attack` | **BLOCKED** | no install script, attacks when it is loaded |
|  | `taster check examples/mandelbrot-loaded-attack --fast` | **PASS** |  |
| [`mandelbrot-env-gated`](mandelbrot-env-gated/) | `taster check examples/mandelbrot-env-gated` | **PASS** | a payload that only fires in production |
|  | `taster check examples/mandelbrot-env-gated --env-variants` | **BLOCKED** |  |
| [`mandelbrot-transitive`](mandelbrot-transitive/) | `taster check examples/mandelbrot-transitive` | **BLOCKED** | a clean-looking package with a hostile dependency |
| [`mandelbrot-model-only`](mandelbrot-model-only/) | `taster check examples/mandelbrot-model-only --no-llm` | **PASS** | an attack only the model-written test program reaches |
|  | `taster check examples/mandelbrot-model-only` | **BLOCKED** |  |
| [`codegen-demo`](codegen-demo/) | `taster check examples/codegen-demo` | **PASS** | the smallest project: one clean dependency |
|  | `taster check examples/codegen-demo -v` | **PASS** |  |

Expected outcomes are predictions until `npm run live:examples` has confirmed them (each README says which). `npm run examples:build` regenerates `vendor/` and the lockfiles from the readable sources.

**Do not run `npm install` in these folders.** That is what `taster check` is for.
