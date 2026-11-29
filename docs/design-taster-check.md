# Design: `taster check` (whole-project check before `npm i`)

**Author:** Adam + Claude, 2026-11-28. **Status:** install-time check built and merged (PR #12); stages 2-8b wired in on `next/wire` (2026-11-29, see "The pipeline"). Written after the fact: Adam approved the approach in conversation before coding, and this note records it so Petr can review the reasoning, not just the diff.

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

## The pipeline (stages 2-8b wired in, 2026-11-29)

**Status:** built on local branch `next/wire` overnight while Adam was away; not reviewed yet. Code: `src/pipeline/pipeline.js` (orchestration, `combineOutcome()`), `src/cli/taster.js` (flags, rendering). Every stage is called through its own contract; no stage's output is changed. Real runs: `docs/live-runs/e2e.md`.

```
 project ─► 1 install whole tree (sandbox, scripts traced) ─► 6 normalize ─► 8a rules: whole-project verdict
             │                                                   (exactly the install-only check above)
             ▼ for each installed package (node_modules walked, scoped + nested, identical copies folded)
           2 metadata (its package.json)                    3 claims (its files; LLM or static, see policy)
             ▼ for each DIRECT dependency (dependencies, optionalDependencies, devDependencies)
           4 exercise, in the same sandbox and install dir, traced:
               load run  require() it (import() as fallback), wait, call nothing
               api run   template: call every export with boring arguments
               api run   LLM-written program (reads the README), if a key is set and it passes the filter
             ▼ for each installed package
           7 compare: its claims vs ITS OWN install scripts (origin lifecycle:<pkg>:*) + its exercise runs
           8b Jev: metadata + claims + comparison + install/exercise Evidence + decisive rules verdict
             ▼
           combineOutcome() ─► PASS / BLOCKED / REVIEW / FAILED + a reason per stage that objected
```

Claims and the exercise runs overlap in time (claims are host-side reads and model calls; exercise runs are sandbox runs). Exercise runs are sequential: they share one scratch directory and `exercisePackage()` numbers its runs by looking at it.

### How the stages combine (the outcome rule)

| Outcome | Raised by |
|---|---|
| **BLOCKED** | rules MALICIOUS on the whole-project install trace (including trace tampering, `TRACE_MISSING`/`TRACE_TAMPERED`: the install is judged with `judge(ev, { installResult })`); rules MALICIOUS on any exercise run (load or API); Jev BLOCK. Wins over FAILED, as before: malware often breaks the run it rides on. |
| **FAILED** | install failed, not traced, or no rules verdict; an exercise run of a direct dependency produced no evidence (no trace file, or a trace with no process of the test program in it), or was killed by the sandbox timeout; a package's `package.json` is missing or unreadable after the install (it is still exercised); the claims or Jev stage threw for a package. A broken check is never PASS (and never only REVIEW). |
| **REVIEW** | rules SUSPICIOUS on the install trace or on a **load** run; a HIGH comparison finding (CLAIM_CONTRADICTED, INJECTION_ATTEMPT, UNDECLARED_CREDENTIAL_ACCESS...); a HIGH metadata finding (typosquat with an install script, a `bin` shadowing `git`); Jev MANUAL_REVIEW. |
| **PASS** | none of the above. |

Why it is shaped like this:
1. **The explainable rules are the floor.** Nothing later can lower a rules MALICIOUS or SUSPICIOUS. Compare, metadata and Jev only add reasons. This is the same rule Jev's own floor follows (`src/jev/thresholds.js`).
2. **A load run is judged like an install script.** Every project that depends on the package runs its top-level code on `require()`. That is the 13-of-30 class the install stage misses.
3. **An API run decides only when MALICIOUS.** The template calls every export with made-up arguments, and many APIs legitimately open servers, connect somewhere or start a helper binary when called. Measured: the template calls `esbuild.serve()`, which listens on `0.0.0.0:8000`, so a SUSPICIOUS-decides rule made the benign Mandelbrot project REVIEW. Credential access, persistence and exfiltration (HIGH) are never an API's job, so they still BLOCK (`api-time-pkg`'s pattern). The MEDIUM/LOW findings are still printed, fed to compare (UNDECLARED_*) and to Jev's features. `decisiveRules()` is the one function that says this. **Limit:** an attacker whose API only phones home (MEDIUM, no credentials) is reported but not REVIEWed by this rule alone.
4. **MEDIUM/LOW compare and metadata findings do not change the outcome by themselves.** UNDECLARED_NETWORK fires on many honest packages whose claims are vague, and NO_REPOSITORY on most small packages. They reach the outcome only through Jev, or not at all.
5. **Jev's placeholder guard defers to the rules when it is unsure** (changed tonight; `docs/design-jev.md`). A confident disagreement still goes to review. Without this, 13 of 18 benign Mandelbrot packages were MANUAL_REVIEW.

The rules verdict Jev wraps per package is `decisiveRules()` (its install scripts + its load run + any MALICIOUS API run), so "Jev agrees with the rules" means the same floor the outcome uses. Jev reads one exercise trace: the worst run's (ties: the template API run, which sees the most).

### Claims policy (cost and latency)

| Mode | LLM claims for | Exercise programs |
|---|---|---|
| default | direct dependencies, and every package whose install script ran | load + template + LLM |
| `--deep` | every installed package | same |
| `--no-llm` (or no API key) | none: static extractor everywhere | load + template |
| `--fast` | as above | none: stage 4 skipped (the install-only check, plus 2, 3, 7, 8b) |
| `--env-variants` | as above | adds a second load run with `NODE_ENV=production` per direct dependency (about 0.7-1.5 s each; off by default). It is a load run, so its findings decide like one. Catches red-team #16's production gate. |

LLM calls run with a concurrency of 4 through `callJson()` (no tools, schema-checked, the shared $3 ledger). Each call's cost and latency is recorded; the report prints the sum and the ledger delta (which also counts failed calls). Measured on Mandelbrot: 14 calls, $0.0235, 45 s wall (most of it the 21 sequential exercise runs); `--no-llm` 23 s.

### Attribution details found while wiring
- **Scripts are matched by folder name AND manifest name.** npm labels a script with `npm_package_name` (the manifest name); a dependency installed under an alias (`"dep": "file:x.tgz"`, `npm:other@1`) lives in a folder with another name. Matching the folder alone made an aliased package's own postinstall invisible to its per-package stages (the whole-project verdict still saw it). Found by a live test; fixed and tested.
- **`lifecycle:unknown`** belongs to no package. It stays in the whole-project rules verdict and is printed under "Install-script findings not tied to an installed package", as are the project's own install scripts.
- **Same name, several versions**: npm does not report the version of a running script, so its findings are attributed to every installed copy with that name (a note says so).

### Output
Human: a per-package table (INSTALL = rules on its own scripts, EXERCISE = load/api, META, CLAIMS/CMP, JEV decision + p), details only for packages with findings, a "Why" list naming the stage behind each reason, stage timings, LLM cost, and the RESULT line. All package text goes through `printable()`.
`--json`: every old field keeps its name and meaning (`packages` is still a count, `verdict` the whole-project rules verdict), plus `reasons`, `packageReports` (metadata, claims, exercise runs with programs and trace paths, per-package rules, comparison, Jev), `timings`, `llm`, `notes`. The full report is also written to `<scratch>/report.json`.

### Tested
`test/pipeline.test.js`: the outcome combination (pure; mutation-checked: making load-run SUSPICIOUS non-decisive fails a test), `decisiveRules`, attribution helpers, the claims policy, the node_modules walk, the concurrency pool, escaping in the rendering, and live no-LLM runs: hostile dependency BLOCKED (by stage install), require-time dependency install-SAFE but BLOCKED (by stage exercise; `--fast` honestly PASSes it), `benign-lib-pkg` PASS, aliased `hello-pkg` PASS with its postinstall attributed. `npm test` never calls the live API (`check.test.js` now passes `--no-llm`).

## The demo project: `examples/mandelbrot`

A real terminal Mandelbrot renderer. Its dependencies were picked to look like a normal tree: `commander`, `chalk`, `complex.js`, `cli-progress`, `pngjs`, `sharp`, and `esbuild` as a dev dependency. **`esbuild` has a real, harmless `postinstall`**, the first benign install script any of our tests run. TASTER traces it (3 processes, about 48 file events) and judges it SAFE, so that's one data point against false positives. (`sharp` 0.35 no longer has an install script; we expected it to.)

`npm run demo:check-hostile` copies the project, adds `test/fixtures/dep-hostile-top` (a clean-looking package bundling a hostile dependency) and gets BLOCKED, with every finding blamed on `taster-evil-dep`. `demo:check-require` adds `require-time-pkg` instead (install-time SAFE, BLOCKED by the exercise load run), and `demo:check-injection` adds `injection-readme-pkg` (REVIEW: the load run's network attempt, CLAIM_CONTRADICTED against its "works offline" README, INJECTION_ATTEMPT).

## Limits and open questions for Petr

- **Install time only** (PR #12): fixed by the pipeline. Stage 4 now loads and calls every direct dependency. Transitive dependencies are only checked at install time (their require-time code runs inside a direct dependency's load run, attributed to that dependency).
- **Private registries:** host downloads use a scratch `HOME`, so the user's `~/.npmrc` (custom registry, auth) is ignored on purpose. Supporting them means passing registry config without passing tokens into the sandbox. Not designed yet.
- **Timeout:** 120 s sandbox timeout, untested on big trees. Probably needs a `--timeout` flag.
- **Should `judge()` itself refuse SAFE when the install failed?** Today `taster check` enforces it, but `demo.js` and (later) the eval runner call `judge()` directly. Petr's call, since `Verdict` is his contract. Option: add an `installError` input to `judge()` and a FAILED/UNKNOWN verdict.
- **The eval runner could use project sources** to test "malicious package hidden in a real project", the evaluation scenario in the proposal. The `file:` tarball path makes that work offline.
- **WSL2 DNS blind spot** (in STATUS known weaknesses): on WSL2 the resolver isn't loopback, so DNS queries never leave the process and names can't be decoded.
