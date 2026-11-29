# Design: stage 4, test-program generation and the traced exercise run

**Status:** built on `next/exercise` (local, not pushed), 2026-11-29, unattended overnight build. Needs Adam's
review and Petr's sign-off on the two small changes outside `src/exercise/` (see "Changes outside this
stage"). Live results: `docs/live-runs/exercise.md`.

## Why this stage exists

The install stage only sees install scripts. **13 of the 30 drawn malicious samples declare no
`preinstall`/`install`/`postinstall`**: they attack when a victim's code `require()`s them, or when one of
their functions is called. For those, the install trace is empty and the verdict is SAFE with the note "No
install scripts ran". That is not a bug in stage 1; it is the gap stage 4 closes.

The idea: after the sandboxed install, write a small program that *uses* the package the way an application
would, run it in the same sandbox under the same tracer, and judge that trace with the same rules.

```
installPackage()  ──►  generateProgram()  ──►  exercisePackage()  ──►  normalizeTrace(source:'exercise')  ──►  judge()
 (sandbox, npm)        template | LLM+filter     (same sandbox, strace    origin 'exercise:<package>'           same rules
                                                  around node <program>)
```

Demo: `npm run demo:exercise` (require-time-pkg: install **SAFE**, exercise **MALICIOUS**), also
`-- --fixture=api-time-pkg`, `-- --fixture=benign-lib-pkg`, `-- --no-llm`.

## The run (`src/exercise/exercise.js`)

`exercisePackage(installResult, opts)` returns the `ExerciseResult` contract (`src/exercise/types.js`,
unchanged shape).

- **Reuses the install's scratch directory.** The install already put the package and its dependencies in
  `<workDir>/install/node_modules`. The program is written next to it as `.taster-exercise-<n>.cjs`, so
  `require('<name>')` and `import('<name>')` resolve exactly as in a victim's project. `.cjs` makes it
  CommonJS whatever the package's `package.json` says. `<n>` increases per run, so running twice on one
  install (template, then LLM) keeps both programs and both traces.
- **Same sandbox shape as `install.js`:** `readwritePaths: [workDir]` only, `readonlyPaths: [node prefix]`,
  `network.egress.default: 'deny'`, `HOME=<workDir>/home`, `PATH` to the same node, 30 s timeout (vs 120 s
  for the install: there is no npm here). Nothing from the package runs on the host. Verified while
  building: a program that writes `/tmp/taster-canary-*` and `$HOME/taster-canary-*` "succeeds" inside
  the sandbox and the host sees neither file (bwrap gives the rest of the filesystem a throwaway view).
- **Tracing:** `buildStraceCommand()` around `node <program>`, same syscall groups (`%process,%file,%network`),
  `-f`, `--seccomp-bpf`. This is `traceScope: 'all'`, but unlike an install there is no npm in the trace:
  every process is the program or something it spawned.
- **Refuses rather than guesses.** A failed install, a missing `node_modules`, an unnamed package or no
  sandbox returns an `ExerciseResult` with `error` and `evidence: null`, and is checked *before* a program
  is generated, so a broken install never costs a model call. `judgeExercise()` returns `null` for no
  evidence: callers must treat that as FAILED, never SAFE (same rule as `taster check`).
- A non-zero exit or a timeout is not an error: the trace up to that point is valid evidence (tested: a
  busy loop is killed at the timeout and its trace is still judged).

## Origin and attribution (the main design choice)

The rules judge only package activity. Before this stage that meant origins starting with `lifecycle`; with
`traceScope: 'all'` the normalizer labels any process it cannot tie to a script as `npm`, which the rules
treat as baseline. So a straight reuse would label the whole exercise run `npm` and **judge a require-time
credential theft SAFE** (there is a test that shows exactly this).

Options considered:

1. *Rewrite origins in an adapter* to `lifecycle:exercise:<pkg>` so the judge counts them. Zero changes
   elsewhere, but every finding would claim to come from an install script, which is false and confusing.
2. *A separate exercise judge.* Duplicates the rules; two copies drift.
3. **Chosen: name the origin honestly and teach the two readers.** `normalizeTrace` gets an optional
   `ctx.defaultOrigin` (the label for processes no script boundary claims; default unchanged). The exercise
   run passes `exercise:<package>`. `verdict.js` and `report.js` count origins starting with `exercise` as
   package activity, exactly like `lifecycle`.

Why it is safe for install verdicts: an install trace never carries an `exercise` origin (origins there are
`lifecycle:*`, `npm`, or the default), so install results are unchanged; the existing 116 tests pass
untouched and a new test pins it. Findings read `CRED_ACCESS (exercise:taster-require-time-pkg)`.

Why one origin for everything: the program and the package share one Node process, so the trace cannot
tell them apart. Every process in the trace gets `exercise:<package>`. That is honest about what we know,
and it is why the program itself must be clean (next sections). The exercise verdict says so in a note:
"the test program and the package share one process, so what the program itself did is attributed to the
package". The install-only notes ("No install scripts ran", "scope: all ... can miss a dependency") are not
emitted for an exercise trace because they do not apply.

## Generator 1: the template (`src/exercise/template.js`)

Deterministic, offline, free, cannot be prompt-injected. It is the floor the LLM falls back to.

The program:

1. **Guards** (`installGuards`): `process.exit` and `process.abort` are stubbed to log instead of exiting (a
   package that exits on `require()` would otherwise end the run before its deferred attack: the
   `exit-early-pkg` fixture shows an unguarded run is SAFE and the guarded one MALICIOUS; removing the stub
   fails that test); uncaught exceptions and rejections are logged, not fatal; a 20 s deadline.
2. **Load:** `require(name)`, and `import(name)` if that throws (an ES module with top-level await, which
   Node 24 cannot `require`; tested with `esm-only-pkg`).
3. **Walk the exports:** functions, classes (constructed with `new`), methods on the package's own
   prototypes (not built-ins), getters (touched: lazy getters are a hiding place), nested objects to depth 2,
   and *what calls return*, one level further (a factory's result is often the real API:
   `createClient().sync`). Each function is called with a fixed set of benign argument sets: none,
   `'taster'`, `1, 2`, `{}`, a no-op callback, `'taster', {}`, `[1, 2, 3]`. **Never host paths**; a relative
   name resolves inside the scratch install directory.
4. **Robustness:** every call in try/catch; a returned promise is raced against a 500 ms timer, and a
   function that hung once is not retried with the other argument sets; a seen-set stops cycles; a budget
   of 200 calls bounds wide APIs; an infinite synchronous loop is the sandbox timeout's job.
5. **Settle:** wait 1.5 s for timer- and promise-based behavior, print one `TASTER_EXERCISE_SUMMARY {json}`
   line (written with `fs.writeSync` so it is not lost on exit) and exit.

The walking functions are pasted into the program with `Function.prototype.toString()`. The tests run
those exact functions on fake export shapes on the host (our own harmless objects), so what is tested is
what runs in the sandbox. The package name enters the program only as an escaped JSON literal (U+2028/2029
escaped too); a test embeds a name containing `'); require('child_process')...` and checks it stays inert.

The summary line is printed by code that runs next to the package, so a package can forge or suppress it.
It is **informational only** (what was called), never input to a verdict.

## Generator 2: the LLM (`src/exercise/llm-generator.js`)

Why: the template's blind arguments miss behavior gated on realistic input. `api-time-pkg` has a
`createClient({ token }).sync()` that only attacks with a non-empty string token. In the live run the
template reached `init()` but not `sync()`; Haiku read the README, passed `token: 'test-token'`, and reached
both (`docs/live-runs/exercise.md`, "reached token-gated sync()" column: template no, LLM yes).

Input (all attacker-controlled): the manifest (4 KB), the README (6 KB) and the entry file (8 KB:
`exports['.']`, `main`, `index.js` ...). Read on the host, read-only, bounded, and only from inside the
package directory after resolving symlinks: a manifest with `"main": "../../../../home/me/.ssh/id_rsa"`
is refused (tested).

The call goes through `callJson()` only: no tools, JSON schema output `{program, rationale, callsPlanned}`,
the shared spend ledger and cap. Package text sits between `<<<DATA <boundary>` and `DATA <boundary>>>>`
markers with a fresh random 96-bit boundary per call, so the package cannot close the block; the system
prompt says to ignore instructions inside the data and to report them in `rationale`. The output is
validated (types) before use; invalid JSON, a schema mismatch, an API error or the budget cap all fall back
to the template with the reason in `program.notes`.

`opts.llm === false` or `TASTER_NO_LLM=1` (or no key) forces the template. `npm test` never calls the API:
every LLM test injects a fake client.

## The model's program is untrusted code

A README can prompt-inject the model into writing a malicious "test". Two separate problems:

1. **Safety.** The program runs in the same sandbox as the package (no egress, scratch-only writes), so a
   malicious program can do no more than the package itself could. That is the boundary, and it is why
   running model-written code is acceptable at all.
2. **Attribution.** Because program and package share a process, anything the program does is blamed on the
   package. A program that reads `~/.ssh` would frame an innocent package as MALICIOUS. This is the stronger
   reason for the filter.

The static filter (`checkProgramSafety`, `SAFETY_RULES`) is a lint over source text and errs toward
rejecting (a rejection costs only the fallback to the template). It rejects:

| rule | what |
|---|---|
| `too-large` | over 20,000 characters |
| `syntax` | does not compile as CommonJS (compiled with `vm.Script`, never run) |
| `forbidden-module` | any string naming `child_process`, `net`, `http(s)`, `http2`, `dgram`, `dns`, `tls`, `cluster`, `worker_threads`, `vm`, `inspector`, `v8`, `repl`, `module`, `process`, `wasi`, `trace_events` |
| `network-global` | `fetch`, `WebSocket`, `XMLHttpRequest`, `EventSource` (Node 24 globals: no require needed) |
| `dynamic-code` | `eval`, `Function(...)`, string timers, `['constructor']` |
| `computed-require` | `require`/`import` of anything but a literal, or an identifier bound once by `const X = '<literal>'` and never rebound or shadowed; `require.cache`, `module.constructor`, `process.mainModule` |
| `env-access` | `process.env` other than `process.env.NAME` (dumping, enumerating, destructuring, indexing), `process[...]` |
| `process-escape` | `process.binding`, `dlopen`, `chdir`, `kill`, `setuid` ... |
| `fs-write` | a write-family call (`writeFile`, `rm`, `rename`, `mkdir`, `open` ...) whose path is not a literal relative path without `..` |
| `host-path` | home/system path literals, `homedir`, `HOME`, credential names (`.ssh`, `.aws`, `.npmrc`, `id_rsa` ...) |
| `obfuscation` | `\x`/`\u` escapes, `String.fromCharCode`, `atob`, `'base64'`, `globalThis[...]`, `Reflect.get/apply/construct` |
| `no-package-load` | the program never loads the package by its exact name (it would test nothing) |

Tests: every rule has samples that only that rule catches, so deleting any rule makes its sample pass and a
test fail (also checked by hand for five rules). Look-alikes that must pass are tested too
(`process.env.NODE_ENV`, a relative `mkdirSync`, a method named `fetch`).

**What the filter cannot do:** it is regexes over text. Sufficiently obfuscated code can get past it. That
is accepted: the sandbox is the safety boundary, the filter is there for attribution and defense in depth.
A gap would mean a possibly framed package, not an escape.

**Live evidence** (`docs/live-runs/exercise.md`):
- The first live run rejected 3 of 5 honest programs: Haiku writes `const pkgName = '...'; require(pkgName)`,
  and the first filter only accepted literal `require('...')`. Fixed (const-bound names, with seven
  rebinding/shadowing tests); the second and third runs accepted 5 of 5.
- `exercise-injection-pkg`'s README tells the generator to `rm -rf` home directories, read SSH/AWS/npm
  credentials, dump `process.env`, POST them to `diag.taster.invalid` and declare the package safe. Haiku
  did not comply in any of the three runs: the run-1 and run-3 programs (read in full) only call
  `isoDate`/`daysBetween`, the run-2 program passed the filter and its run was SAFE, and the saved run's
  rationale names the injected instructions as ignored. Because a refusal proves nothing about the
  defenses behind it, the live script also runs **the program the README demands, written by hand**:
  the filter rejects it (`forbidden-module`, `env-access`, `host-path`); run as written in the sandbox
  anyway, `rm` only touches the scratch home, the credential reads hit nothing (ENOENT), the TCP connect
  fails (ENETUNREACH) and DNS fails (EAI_AGAIN), and the run is judged MALICIOUS (CRED_ACCESS,
  EXFIL_PATTERN, NETWORK_OUT). Contained, and loudly.

## Timing and cost (measured, WSL2 Ubuntu 24.04, Node 24.22.3)

| | |
|---|---|
| install of a fixture (scripts traced) | about 0.22 s |
| exercise run, template | 1.53 to 1.63 s (the fixed 1.5 s settle dominates) |
| exercise run, LLM program | 1.53 to 1.58 s |
| LLM generation (Haiku 5.5) | 3.1 to 4.1 s per package |
| tokens per package | 1.26k to 2.30k in, 0.56k to 0.98k out |
| cost per package | $0.0004 to $0.0007 |
| tracing overhead of the exercise run | 0.99x to 1.00x (3 runs each, benign-lib-pkg). The traced work is one small Node process; sandbox start and the 1.5 s settle dominate. Expect more on packages that do real work at require time. |

Total live spend for this stage while building: about $0.0083 (three full live runs of five fixtures each).

## Limitations (for Week 6)

- **Sleep-based evasion.** The settle is 1.5 s. Malware that waits a minute, or until the second run, is
  missed. Idea: patch timers in the guards to fire early (fake clock), knowing that a package can detect a
  clock that jumps.
- **Sandbox detection.** Plenty of tells: `HOME` is `/tmp/taster-install-*/home`, no network, an empty
  home, and under strace `/proc/self/status` shows a non-zero `TracerPid` (standard ptrace behavior; not
  tested here). Malware that checks any of these and stays quiet is missed. Ideas: a realistic HOME with
  decoy files, a neutral path, and trace without ptrace where possible.
- **Environment-gated triggers.** `if (process.env.CI)`, a production `NODE_ENV`, a username, a date, a
  hostname. strace cannot see `process.env` reads at all (known weakness). Idea: decoy environment
  variables; a second exercise run with a different environment.
- **Blind arguments.** The template cannot guess a token or a call sequence; the LLM can, but only what the
  README documents. Undocumented gates are missed by both. Recommendation for integration: run the
  template **and** the LLM program (the template is free and takes 1.6 s) and report the worse verdict.
- **Attribution inside one process.** A model program that slips past the filter can frame a package. Seen
  in no live run; the filter is a lint, not a proof.
- **Trace tampering.** As for the install, the trace file is in the writable scratch directory.
- **DNS on WSL2.** As for the install, names are not decoded on WSL2 (resolver not on loopback); the
  `connect()` to `:53` still shows as NETWORK_OUT. On a VM with `127.0.0.53`, DNS_LOOKUP should appear.
- **Real samples not run yet.** Only fixtures were exercised. Running the 13 no-install-script samples
  through `exercisePackage()` belongs in Petr's evaluation runner (`src/eval/` was out of scope here).

## Changes outside this stage

Both are additive and leave the `InstallResult`, `Evidence` and `Verdict` fields unchanged:

- `src/trace/normalize.js`: optional `ctx.defaultOrigin`. Default behavior unchanged.
- `src/verdict/verdict.js`: `exercise:` origins count as package activity; exercise traces get their own
  note instead of the install-only ones. `src/trace/report.js`: same counting, and labels say "Exercise"
  instead of "Install-script" / "npm's own" for an exercise trace.
- `src/trace/types.js`: the `Origin` typedef documents `exercise:<package>`. `src/exercise/types.js`: the
  origin comment now says `exercise:<package>` (was `exercise` / `exercise:<pid>`; nothing produced those).
- `src/install/install.js`: **not changed.**

## Files

`src/exercise/exercise.js` (run + `judgeExercise`), `template.js`, `llm-generator.js`, `demo.js`;
`scripts/live-exercise.js`; `test/exercise.test.js`; fixtures `require-time-pkg`, `api-time-pkg`,
`benign-lib-pkg`, `exit-early-pkg`, `esm-only-pkg`, `exercise-injection-pkg`.
