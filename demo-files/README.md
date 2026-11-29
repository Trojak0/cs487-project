# Demo: `taster check` on a fresh Ubuntu 24.04

Screenshots from a clean run, 2026-11-28. Nothing here is staged or edited: each image is a real Windows Terminal window, captured as the commands ran.

**The machine.** A brand-new Ubuntu 24.04.5 instance created just for this (`wsl --install Ubuntu-24.04 --name taster-vm`), with only the stock image installed: no Node, bubblewrap, strace, unzip or compiler. It was set up by following the repo `README.md` word for word: the apt line, nvm + Node 24, clone, `npm install`, `npm link`. *Honest caveat:* it is a separate, freshly installed distribution, but it runs under WSL2's lightweight VM (shared kernel), not a standalone VirtualBox/Hyper-V VM.

## The run

| # | Screenshot | What it shows |
|---|---|---|
| 1 | [01-fresh-vm-setup-and-tests.png](01-fresh-vm-setup-and-tests.png) | The README setup works on a bare machine: Node 24, bubblewrap 0.9.0, strace 6.8, the merged `main` (PR #12), the sandbox answering ("hello from inside MXC"), **116 of 116 tests passing**. |
| 2 | [02-taster-check-pass.png](02-taster-check-pass.png) | `taster check` on `examples/mandelbrot` with nothing installed yet. All 18 packages are installed offline in the sandbox in 0.4 s. The one install script that ran (`esbuild`'s real postinstall) is traced and judged SAFE. **RESULT: PASS, exit code 0.** |
| 3 | [03-mandelbrot-after-install.png](03-mandelbrot-after-install.png) | Only then `npm ci` on the machine itself, and `npm start` draws the set in true color. |
| 4 | [04-mandelbrot-seahorse-zoom.png](04-mandelbrot-seahorse-zoom.png) | `npm run seahorse`: 200x zoom into Seahorse Valley. |
| 5 | [05-taster-check-blocked.png](05-taster-check-blocked.png) | `npm run demo:check-hostile`: the same project plus `taster-clean-top`, a clean-looking package that bundles a hostile dependency. Every finding is attributed to `taster-evil-dep`, the package the developer never chose: blocked reads of `~/.ssh/id_rsa` and `~/.aws/credentials`, a write to `~/.bashrc`, network attempts, `id`. **RESULT: BLOCKED, exit code 1.** |
| 6 | [06-png-render.png](06-png-render.png) | `npm run png`: a 1600x1000 render with a progress bar (`cli-progress`, `pngjs`). |
| 7 | [07-rendered-mandelbrot-1600x1000.png](07-rendered-mandelbrot-1600x1000.png) | The image that run produced. |

## Things worth noticing

- **Screenshot 5 has five findings, not six.** `DNS_LOOKUP` is missing on WSL2 because its DNS resolver is `10.255.255.254`, not a loopback address. Inside the sandbox the query never leaves the process, so there is nothing to decode. The attempt still shows up under NETWORK_OUT (`10.255.255.254:53/udp`). Known weakness, recorded in `docs/STATUS.md`.
- **Screenshot 3 has an npm warning:** `npm warn install-scripts ... approve <pkg> to allow`. npm 11 now skips dependency install scripts until you approve them, so `esbuild`'s postinstall did *not* run on the host. That's where TASTER helps: screenshot 2 already shows what that script does inside the sandbox, which is the evidence you need to decide whether to approve it.
- **No package code ran on the machine before the check.** In screenshot 2, `node_modules` is empty and `taster check` downloads tarballs with `npm cache add` (stored compressed, never extracted). Everything runs inside the sandbox.

## Reproduce

On any machine set up from the repo README:
```bash
npm link
cd examples/mandelbrot && taster check && npm ci && npm start
cd ../.. && npm run demo:check-hostile
```
