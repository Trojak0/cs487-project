# Design: `taster check` (whole-project check before `npm i`)

**Author:** Adam + Claude, 2026-11-28. **Status:** built and merged (PR #12). Written after the fact: Adam approved the approach in conversation before coding, and this note records it so Petr can review the reasoning, not just the diff.

## The goal

A developer runs one command in a project before installing anything:

```bash
taster check && npm ci
```

TASTER installs the project's **entire dependency tree** inside the MXC sandbox with install scripts on and traced, judges what those scripts did, and only lets the real install go ahead if nothing harmful ran. This is the user-facing shape the proposal describes ("checks packages installed by a developer"), built on top of stages 1, 5, 6 and 8 without changing them.

## The flow

```
 project dir                    HOST (no package code runs)                      SANDBOX (MXC, no network)
 package.json ──► 1 pin ──► 2 plan ──► 3 download ──────────────────►  4 npm ci --offline, scripts ON + strace
 package-lock      lockfile    which       npm cache add: tarball into                     │
                   (or make    tarballs    scratch cache, integrity-checked,               ▼
                   one with    for THIS    never extracted                5 normalizeTrace ─► judge ─► 6 report
                   --package-  platform                                     (unchanged)    (unchanged)   PASS/BLOCKED/
                   lock-only)                                                                            REVIEW/FAILED
```

| Step | Code | Runs package code? |
|---|---|---|
| 1 Pin | `prepareProject()`, `src/install/project.js` | No. Copies `package-lock.json`, or runs `npm install --package-lock-only --ignore-scripts` (resolves versions only). |
| 2 Plan | `planProjectFetch()`, same file (pure, unit-tested) | No. Reads the lockfile. |
| 3 Download | `prepareProject()` → `npm cache add <urls>` | No. Stores compressed tarballs, verified against lockfile integrity. |
| 4 Install | `installPackage({ source: { kind: 'project', dir } })`, `src/install/install.js` | **Yes, inside the sandbox only.** `npm ci --offline --dangerously-allow-all-scripts`, same script-shell wrapper and strace as before. |
| 5 Judge | `normalizeTrace()` + `judge()`, unchanged | No |
| 6 Report | `check()`, `outcome()`, `findingsByScript()`, `src/cli/taster.js` | No |

## From install-only to the whole pipeline (Petr + Claude)

`taster check` now runs `checkProject()` (`src/pipeline/pipeline.js`) instead of the install alone. The install stage above is unchanged and still decides on its own with `--fast`. After it, per installed package: metadata (stage 2), claims (stage 3, the model for direct and scripted packages when a key exists), then each **direct** dependency is exercised in the sandbox (a load run, a template API run, and a model-written API run) and every package's claims are compared with what was seen (stage 7). Decisions, all approved by Petr:

1. **Rules are the floor; later stages only add reasons.** Install MALICIOUS is BLOCKED and SUSPICIOUS is REVIEW as before. Only HIGH compare or metadata findings add REVIEW; MEDIUM and LOW are reported, not decisive.
2. **Only the load run counts like an install script.** An API run decides only when it is MALICIOUS, per run (`esbuild.serve()` legitimately listens on a port). The load run is the one that matches what `require` does for every user.
3. **Every run is its own record** (`RunRecord`: kind, generator, environment, verdict, outcome). Nothing reads a merged exercise verdict, so a clean template run can never average away a malicious model run.
4. **A run that did not finish cleanly is FAILED**, load and API alike, and a timeout is named even beside a SUSPICIOUS run. No evidence is not evidence of safety.
5. **Blame per package** by exact `lifecycle:<name>:` prefix matched against the folder name and the manifest name; `lifecycle:unknown` stays project-wide.
6. **Jev runs per package and is advisory** (see `docs/design-jev.md`): its result is in the report, the table and `--json`, and `combineOutcome` ignores it until its weights are trained on real labeled runs.
7. **Strict arguments.** `--json --no-llm --fast --deep --env-variants -v`; an unknown option is an error, never a directory, because the silent readings are the dangerous ones (a typo of `--no-llm` that leaves the model on sends package text to an API). The model is ON by default when a key exists, and the first line says so.
8. **`-v` is detail, not a different check:** live lines while it runs, then every run and the model's program (labelled as the model's, capped, full text in `report.json`). It never changes the outcome, the exit code or `--json`.

Known limits of this wiring are in `docs/STATUS.md` (the "Pipeline:" rows). The live run is `npm run live:check` (`docs/live-runs/check.md`) and `test/pipeline-live.test.js`.

## Decisions, and why

1. **One sandbox run for the whole tree, not one per package.**
   A single package can't install offline on its own: its dependencies would be missing. One `npm ci` is also what the developer's `npm i` would do, so the trace shows exactly the behavior they would have gotten, and the existing per-script attribution (`npm_package_name`/`npm_lifecycle_event` from the wrapper) already says which package did what. Measured: the Mandelbrot project (18 packages) installs in about 0.5 s inside the sandbox.

2. **Download with `npm cache add`, not `npm ci --ignore-scripts` on the host.**
   Both would fill the cache. `npm ci --ignore-scripts` also *extracts* every package onto the host, while `cache add` only stores the compressed tarball. That's the same safety level as `npm pack`, which CLAUDE.md already allows. Nothing a package contains is ever written out as files on the host.

3. **The lockfile is the guarantee.**
   Every downloaded tarball is checked against the lockfile's `integrity` hash, and a later host `npm ci` checks the same hashes, so the developer installs exactly the bytes TASTER judged. If the project has no lockfile, we generate one in scratch and say so in a note. Versions resolved at check time could drift before the developer installs, so they should commit a lockfile.

4. **Only `package.json` and the lockfile go into the sandbox.**
   Not `.npmrc` (registry tokens), not `.env`, not source files. A hostile postinstall finds nothing worth stealing. `file:` tarball dependencies are copied too, but **only from inside the project directory**: a lockfile saying `file:../../etc/x.tgz` is refused, so `taster check` can't be used to copy arbitrary host files.

5. **Anything we can't install offline is refused, never skipped.**
   Git dependencies, workspace/`link` entries, entries without an integrity hash, lockfile v1, and required packages for another platform all make the check FAILED with a message. Optional platform-specific packages (sharp's and esbuild's per-platform binaries) that don't match this machine are skipped, exactly as `npm ci` skips them. (Fail loud, design principle 4.)

6. **A check that couldn't run is FAILED, never PASS.**
   `outcome()` returns PASS only if the install succeeded **and** a trace exists **and** the verdict is SAFE. Found on Adam's WSL2: with no `strace`, `demo:hostile` printed SAFE on a crashed install. MALICIOUS wins even if the install then failed, because malware often breaks the install it rides on. Mutation-checked: removing this rule makes a test fail.

7. **Exit codes for scripting and CI:** 0 PASS, 1 BLOCKED, 2 REVIEW (SUSPICIOUS), 3 FAILED. `--json` prints a machine-readable result.

8. **Package-controlled text is escaped** (`printable()`: printable ASCII only) before printing, so a package name or script output can't inject terminal escape sequences.

## Contract change (Petr: this is the one to know)

`PackageSource` in `src/install/types.js` gains a third kind:

```js
{ kind: 'project', dir: string }
```

For a project source, `InstallResult.package` is the project's own name/version, `sha256` is of `package-lock.json`, `manifest`/`lifecycle` are the project's, and `warnings` can include preparation notes (e.g. "no package-lock.json"). **Tarball installs are unchanged**, so the eval runner and the demos are unaffected. `Evidence` and `Verdict` are unchanged.

## Tested

- `test/check.test.js`, 16 tests:
  - lockfile planning: registry, bundled, other-platform optional, `!os`, git, link, missing integrity, v1, `file:`
  - preparation: path escape refused, `.npmrc`/`.env` not copied, lockfile generation, `cache add` batching
  - the outcome rules
  - two **live** end-to-end runs (hostile dependency gives BLOCKED with exit 1; harmless gives PASS with exit 0). These use local tarballs only, so they need no network.
- Writing the live test found a real bug: with no lockfile, `file:` tarballs weren't in place for lockfile generation. Fixed before merging.
- Real runs on WSL2 and on a fresh Ubuntu 24.04 instance set up from the README: see `demo-files/`.

## The demo project: `examples/mandelbrot`

A real terminal Mandelbrot renderer. Its dependencies were picked to look like a normal tree: `commander`, `chalk`, `complex.js`, `cli-progress`, `pngjs`, `sharp`, and `esbuild` as a dev dependency. **`esbuild` has a real, harmless `postinstall`**, the first benign install script any of our tests run. TASTER traces it (3 processes, about 48 file events) and judges it SAFE, so that's one data point against false positives. (`sharp` 0.35 no longer has an install script; we expected it to.)

`npm run demo:check-hostile` copies the project, adds `test/fixtures/dep-hostile-top` (a clean-looking package bundling a hostile dependency) and gets BLOCKED, with every finding blamed on `taster-evil-dep`.

## Limits and open questions for Petr

- **Install time only with `--fast`.** Packages that attack when `require()`d (13 of the 30 drawn samples) need stage 4, which the default run now does for direct dependencies. `taster check` prints the limit that applies on every run.
- **Private registries:** host downloads use a scratch `HOME`, so the user's `~/.npmrc` (custom registry, auth) is ignored on purpose. Supporting them means passing registry config without passing tokens into the sandbox. Not designed yet.
- **Timeout:** 120 s sandbox timeout, untested on big trees. Probably needs a `--timeout` flag.
- ~~**Should `judge()` itself refuse SAFE when the install failed?**~~ **Decided (Petr, 2026-11-29): yes.** `judge(evidence, install)` now requires the install outcome and returns `UNKNOWN` (never SAFE) for a failed install with nothing found; findings still win. `taster check` maps `UNKNOWN` to FAILED. See `docs/STATUS.md` decisions.
- **The eval runner could use project sources** to test "malicious package hidden in a real project", the evaluation scenario in the proposal. The `file:` tarball path makes that work offline.
- **WSL2 DNS blind spot** (in STATUS known weaknesses): on WSL2 the resolver isn't loopback, so DNS queries never leave the process and names can't be decoded.
