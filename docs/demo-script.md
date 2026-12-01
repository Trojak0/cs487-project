# Demo recording script

One continuous take on the VM, cut for waiting in the edit. Every command runs against a committed project in
`examples/` (see `examples/README.md`), and every expected outcome below was run on the VM without the model
(`docs/live-runs/examples.md`). The model-ON outcomes are checked in the rehearsal, step 3, before you record.

## 1. Prepare the VM (off camera)

```bash
cd ~/cs487-project && git checkout main && git pull origin main
npm link                                  # puts `taster` on PATH
npm run check                             # sandbox usable?
npm test 2>&1 | grep -E "^(# |ℹ )(tests|pass|fail)"     # expect fail 0
grep -c ANTHROPIC_API_KEY .env            # 1 = the model is available (needed for the model-ON takes)
git status --short                        # expect nothing
```

The DNS bullet on three takes (`ssh-thief`, `loaded-attack`, `transitive`) shows the VM's resolver search domain
appended to the lookup name (`exfil.taster.invalid.east.wireless.uic.edu` on yours). That is real evidence and the
tool does not hide it. If you do not want that name in the video, turn the search domain off before recording
(for example `resolvectl domain <interface> ""`, undo it afterwards) or cut those lines.

## 2. Terminal for the recording

`clear`, a short prompt (`PS1='$ '`), a large font, a window about 110 columns wide. Run everything from the repo
root. Nothing you type needs `sudo`, and nothing here runs on the host except the check itself.

## 3. Rehearse (off camera), once, with the model ON

```bash
npm run live:examples -- --with-model     # all 11 runs, model ON, writes docs/live-runs/examples-model.md
```

Compare it with the no-model table: every row should say `HELD`. If a row says `MISSED`, paste it to Petr/Claude
before recording; the model-ON run can differ (for example a model-written test program that finds more). That
file is not committed by this script; commit it only if you want it as a record.

## 4. The takes

Say the narration, run the command, and let the waiting run (it is cut in the edit). The step line `[4/6]` is the
slow one and says so on screen. All takes use the model (`Model: ON`) except where marked.

| # | Show | Commands | What to point at |
|---|---|---|---|
| 1 | **PASS**: a real project | `taster check examples/mandelbrot` | the six `[n/6]` steps; "Checked N packages"; esbuild's install script traced and clean; `VERDICT PASS`. Add `echo $?` to show exit code 0 |
| 2 | **What the steps do**, on the smallest project | `taster check examples/codegen-demo -v` | one dependency, so `-v` fits a screen: the load run and the API run, each `SAFE`, then the table and the `TASTER` / `JEV` / `VERDICT` block |
| 3 | **BLOCKED**: credentials at install time | `diff -r examples/mandelbrot examples/mandelbrot-ssh-thief --exclude=package-lock.json`<br>`cat examples/mandelbrot-ssh-thief/extra-package/postinstall.js`<br>`taster check examples/mandelbrot-ssh-thief` | the diff is one package; the script is twenty lines; the bullets name exactly those files and the connection attempt; `Do not install.` |
| 4 | **REVIEW**: the name is the problem | `diff -r examples/mandelbrot examples/mandelbrot-typosquat --exclude=package-lock.json`<br>`taster check examples/mandelbrot-typosquat` | `chalkk` vs `chalk`; the only finding is the name; nothing misbehaved, so a person decides |
| 5 | **REVIEW** again, a different cause | `taster check examples/mandelbrot-phone-home` | one connection attempt and nothing else: suspicious, not proven. Contrast with take 3 (same tool, different severity) |
| 6 | **BLOCKED**: no install script, attacks when loaded | `taster check examples/mandelbrot-loaded-attack`<br>`taster check examples/mandelbrot-loaded-attack --fast --no-llm` | the first is `(when it is loaded or called)`; the second PASSES, and the closing line says what was not checked. This is the honest limit of an install-only scanner |
| 7 | **The known hole**, then the fix | `taster check examples/mandelbrot-env-gated`<br>`taster check examples/mandelbrot-env-gated --env-variants` | the first PASSES (a payload gated on `NODE_ENV=production` is invisible); the second loads it in production mode and blocks. Documented in `docs/STATUS.md` |
| 8 | **BLOCKED**: the hostile package you did not choose | `taster check examples/mandelbrot-transitive` | the blame is on `taster-evil-dep`, a dependency of the package that was added, not on the package itself |
| 9 | **FAILED** is never a pass | `taster check examples/mandelbrot-fails-to-run`<br>`echo $?` | "could not be fully checked"; exit code 3. Note: this take also prints `JEV ERROR: the learned judge failed` (Jev refuses a run with no evidence; the outcome is right either way). Say so, or skip this take until that is changed |
| 10 | Close: the exit codes | `taster check --help` | `0 PASS, 1 BLOCKED, 2 REVIEW, 3 FAILED`, so a CI job can gate on it: `taster check && npm ci` |

Optional extras: `taster check examples/mandelbrot-ssh-thief --json | head -c 600` (the machine-readable form),
and `taster check examples/mandelbrot-ssh-thief -v` (everything behind the summary; long).

## 5. Notes for the edit

- Each full check of a Mandelbrot variant takes about 30 seconds (the `--env-variants` run about 40); `--fast`
  runs take 1 to 2 seconds and `codegen-demo` about 3. Cut the waiting after `[4/6]`.
- With the model ON each run is slower and costs a fraction of a cent. The rehearsal (step 3) already ran every take once.
- Everything on screen is escaped, the sandbox has no network, and the packages are harmless simulations that
  attempt, but read or send nothing real.
