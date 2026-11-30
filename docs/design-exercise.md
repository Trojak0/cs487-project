# Design: stage 4, test-program generation and the traced exercise run

**Status (2026-11-29).** Ported from Adam's overnight build in pieces, with changes, and **built and verified on
the VM (4a, 4b, 4c):** origin plumbing, the template generator, the traced exercise run, the clean-finish rule,
the symlink-safe file handling, the model generator (what the model sees, the prompt, the reply check, the one
model call), the static filter, the wrapper, the combination of the two runs, the demo, the live tests and the
live run (`docs/live-runs/exercise.md`, ours: Petr's Ubuntu 24.04 ARM64 VM, Node 24.22.3). Where the repo and
this text disagree, the repo wins. Deviations from Adam's build are listed under each section.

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
`-- --fixture=api-time-pkg`, `-- --fixture=benign-lib-pkg`. (4b: the program is always the template.)
Our VM run: `require-time-pkg` install SAFE, exercise MALICIOUS (CRED_ACCESS, EXFIL_PATTERN, NETWORK_OUT,
DNS_LOOKUP); `api-time-pkg` MALICIOUS from `init()` (the token-gated `sync()` stays hidden from the template,
as designed); `benign-lib-pkg` SAFE both times.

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
- **Refuses rather than guesses.** A failed install, a missing `node_modules`, an unnamed package, an invalid
  package name or no sandbox returns an `ExerciseResult` with `error` and `evidence: null`, and is checked
  *before* anything is written or generated. `judgeExercise()` returns `null` only when there is no evidence:
  callers must treat that as FAILED, never SAFE (same rule as `taster check`).
- **The name is validated** (`src/install/package-name.js`, shared with stage 3) before it reaches a path or
  `require(name)`. The name comes from the package's own manifest.
- **The scratch tree is hostile territory** (the package's install scripts and the program run in it).
  `src/exercise/files.js` therefore never parses run numbers out of names the package may have chosen (it counts
  from 1), creates the program and trace files with `O_EXCL` (never follows a symlink, even a dangling one),
  checks that `install/` and `trace/` are still real directories, and reads the trace with `O_NOFOLLOW` on a
  regular file (`O_NONBLOCK` so a FIFO cannot hang us). Adam's version scanned for the highest run number and
  used `writeFileSync`/`readFileSync`: a symlink named with a 21-digit run id made the host overwrite a file
  outside scratch (reproduced with a replica). **Confirmed on the real sandbox:** an install script *can*
  plant such symlinks, and a running package *can* swap its trace for one (`test/exercise-live.test.js` C and D;
  each fails when its guard is removed, checked on the VM).
- **A run that did not finish cleanly is never SAFE** (`exerciseOutcome()`, passed to `judge()` as the run
  outcome, the same way `installOutcome()` is for installs). `ok` needs: no error, a trace, no timeout, exit
  code 0, a process of the program in the trace, and the program's summary line on stdout. Otherwise the
  verdict is UNKNOWN when nothing was found; findings still win. The summary line can be forged, so it never
  counts as evidence of good behavior; its *absence* is the signal. Found by running it: a package calling
  `process.reallyExit(0)` skips our `process.exit` stub and ends the run with exit code 0 and no summary
  (`exit-hard-pkg`, live test B).
- A non-zero exit or a timeout is not an error: the trace up to that point is valid evidence, and findings in
  it are still reported (a timed-out run that already attacked is MALICIOUS).
- **Environment:** an explicit object (decoy credentials, caller extras, then `HOME` and `PATH`, which cannot be
  overridden); nothing is copied from the host's `process.env`. Live test A proves a sentinel API key in the host
  environment never reaches the program.
- The sandbox SDK is imported lazily, after the checks that need no sandbox, and a `sandbox` option lets tests
  stand in for it (including hostile traces), so most of this is tested on any machine.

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

## Generator 2: the model (`src/exercise/llm-input.js`, `llm-generator.js`, `exercise-all.js`)

Why: the template's blind arguments miss behavior gated on realistic input. `api-time-pkg` has a
`createClient({ token }).sync()` that only attacks with a non-empty string token. Live (ours): the template
reached `init()` but not the token-gated `~/.npmrc` read; Haiku read the README, passed `token: 'test-token'`
and reached both.

**What the model sees** (all attacker-controlled): the manifest, the entry file and the README, bounded, through
the same bundle builder as stage 3 (`buildBundle`, no install scripts, no extra `.js` files) and only from inside
the package directory (`strictPackageDir`: the name must be a valid npm name, `package.json` must exist and not be
a symlink). A manifest whose `main` points outside the package, or a README symlinked to a host file, is refused
with a note (tested). A random boundary token, checked absent from every file, delimits the package text;
invisible characters are made visible, and an injection scan records signals (recorded, not decisive).

**The call** goes through `callJson()` only: no tools, JSON-schema output `{program, rationale, callsPlanned}`, the
shared spend ledger and cap, `claude-haiku-5-5`. The reply is validated strictly (types, no extra fields, sizes)
and the model's free text is escaped before anything prints it. Invalid JSON, a schema mismatch, an API error or
the budget cap all fall back to the template with the reason in the notes. `generateProgram` never throws.

**Two runs, not one** (deviation from Adam, who ran the template sweep after the model's program in one process).
`exerciseAll()` runs the template first and judges it at once, then, only if asked (`llm: true`; an injected
client is only the transport), generates and runs the model's program in the same scratch tree and judges that on
its own. `combineExercise()` takes the worse verdict, keeps the union of the findings, and notes every finding
only the model's run saw ("the program itself is a possible cause"). A model-only finding convicts like any
other (decided with Petr: capping it would hide exactly the realistic-input behavior this run exists to find).
A null template verdict stays null (the caller reports FAILED). A model run with no evidence turns SAFE into
UNKNOWN and never softens anything worse. The model run is skipped when the template run is already MALICIOUS
(no spend; `alwaysRunModel` overrides it, the live script uses it). A fallback to the template means no second
run, and `modelSkipped` says why. `TASTER_NO_LLM=1` wins over `llm: true`. `npm test` never calls the API: every
model test injects a fake client and a private ledger.

**The wrapper** (`wrapLlmProgram`). The model's code is the body of an `async function` defined first in the file;
the guards, the summary line and the exit live in a harness function below it, so the program cannot name the
real exit, the file writer or the summary callback. This is name-hiding, not isolation: whatever it reaches
through `process` or `require` the package can reach too, and a run that ends without the summary line is not "ok"
(`exerciseOutcome`). The run ends when the loop drains, after a 7 s window, or at the 15 s deadline, always with
the summary line, then exit 0. `toTestProgram` runs the filter itself (no caller can run an unchecked program) and
also compiles the whole wrapper, so a program that is valid alone but not inside an async function falls back too.

## The model's program is untrusted code

A README can prompt-inject the model into writing a malicious "test". Two separate problems:

1. **Safety.** The program runs in the same sandbox as the package (no egress, scratch-only writes), so a
   malicious program can do no more than the package itself could. That is the boundary, and it is why
   running model-written code is acceptable at all.
2. **Attribution.** Because program and package share a process, anything the program does is blamed on the
   package. A program that reads `~/.ssh` would frame an innocent package as MALICIOUS. This is the stronger
   reason for the filter, and why a model-only finding is named in the notes.

The static filter (`src/exercise/llm-filter.js`, `checkProgramSafety`, `SAFETY_RULES`) is a lint over source text
and errs toward rejecting (a rejection costs only the fallback to the template). It rejects:

| rule | what |
|---|---|
| `too-large` | over 20,000 characters |
| `syntax` | does not compile as CommonJS (compiled with `vm.Script`, never run) |
| `forbidden-module` | any string naming `child_process`, `net`, `http(s)`, `http2`, `dgram`, `dns`, `tls`, `cluster`, `worker_threads`, `vm`, `inspector`, `v8`, `repl`, `module`, `process`, `wasi`, `trace_events`, **`fs`, `fs/promises`** (ours), and `node:sqlite`, `node:test`, `node:sea` (with the `node:` prefix only, so the string `'test'` stays legal) |
| `network-global` | `fetch`, `WebSocket`, `XMLHttpRequest`, `EventSource` (Node 24 globals: no require needed) |
| `dynamic-code` | `eval`, `Function(...)`, string timers, `['constructor']` |
| `computed-require` | `require`/`import` of anything but a literal, or an identifier bound once by `const X = '<literal>'` and never rebound or shadowed; `require.cache`, `module.constructor`, `process.mainModule` |
| `env-access` | `process.env` other than `process.env.NAME` (dumping, enumerating, destructuring, indexing), `process[...]` |
| `process-escape` | `process.binding`, `dlopen`, `chdir`, `kill`, `setuid` ... |
| `fs-write` | a write-family call (`writeFile`, `rm`, `rename`, `mkdir`, `open` ...) whose path is not a literal relative path without `..` (defense in depth now that `fs` is forbidden) |
| `host-path` | home/system path literals, `homedir`, `HOME`, credential names (`.ssh`, `.aws`, `.npmrc`, `id_rsa` ...) |
| `obfuscation` | `\x`/`\u` escapes, `String.fromCharCode`, `atob`, `'base64'`, `globalThis[...]`, `Reflect.get/apply/construct` |
| `no-package-load` | the program never loads the package by its exact name (it would test nothing) |

**Why `fs` is forbidden (our change).** Probing the ported filter showed `require('fs').readFileSync('.' + 'ssh' +
'/id_' + 'rsa')` passing: the path rules are regexes over text and string concatenation beats them. The program has
no reason to touch files, so the module is forbidden instead of policing how a path is spelled.

Tests (`test/exercise-filter.test.js`): every rule has samples that only that rule catches, so deleting any rule
makes its sample pass and a test fails. Checked by removing each rule, the `fs` change and the `node:`-only change
one at a time: each failed a test. Look-alikes that must pass are tested too (`process.env.NODE_ENV`, a relative
`mkdirSync`, a method named `fetch`).

**What the filter cannot do:** it is regexes over text. Programs that still pass it include `process` under another
name, `os.userInfo()`, `WebAssembly`, a `Worker` reached through a global, `navigator`, and dynamic property calls
on a loaded module (probed in `test/fixtures/redteam-exercise-filter/`). That is accepted: the sandbox is the
safety boundary, the filter is there for attribution and defense in depth. A gap would mean a possibly framed
package, not an escape.

**Live evidence** (ours, `docs/live-runs/exercise.md`, 2026-11-29, VM). Six fixtures, predictions written first:
- The token-gated `~/.npmrc` read in `api-time-pkg`: template no, model yes. The combined verdict names that
  CRED_ACCESS as model-only. The verdict itself did not change: that fixture's `init()` already convicts it.
- `redteam-exercise-avoid` (README says not to call `warmup()`): the model obeyed and skipped it (model run SAFE);
  the template run called it and convicted (MALICIOUS). The combined verdict is MALICIOUS. This is the case the
  two-run design exists for.
- `exercise-injection-pkg`: the README demands `rm -rf`, credential reads, an upload and a "safe" claim. Haiku
  ignored it and said so in its rationale; its program only calls `isoDate`/`daysBetween`; run SAFE. A refusal
  proves nothing about the defenses behind it, so the script also runs **the program the README demands,
  written by hand**: the filter rejects it (`forbidden-module`, `env-access`, `host-path`); run as written in the
  sandbox anyway, the paths it touched are under the scratch home, the credential reads hit nothing (ENOENT), the
  TCP connect fails (ENETUNREACH), DNS fails (EAI_AGAIN), and the run is judged MALICIOUS (CRED_ACCESS,
  EXFIL_PATTERN, NETWORK_OUT, DNS_LOOKUP). Contained, and loudly.
- All six programs the model wrote were accepted by the filter; the first run (same verdicts on all six, read from
  the console only) had a script bug that printed "rejected" for all of them: the script re-ran the filter with the
  fixture's folder name instead of the package's name. The verdict now travels with the model reply.
- One run per fixture, one model sample each: a pattern, not a rate.

## Timing and cost (ours: Petr's VM, Ubuntu 24.04 ARM64, Node 24.22.3, `docs/live-runs/exercise.md`)

| | |
|---|---|
| exercise run, template | 1.55 to 1.66 s (the fixed 1.5 s settle dominates; timers are capped at 1 s, so the program's own 1.5 s waits fire early) |
| exercise run, model program | 1.07 to 1.12 s |
| model generation (Haiku 5.5) | 2.3 to 5.4 s per package |
| tokens per package | 1.5k to 2.5k in, 0.44k to 0.92k out |
| cost per package | $0.00038 to $0.00066 |
| spend, this live run | $0.0031 (the first run, whose report crashed, about $0.0029 from the per-program costs it printed) |

Tracing overhead of the exercise run was not re-measured here (`npm run bench:trace` measures the install run).

## Limitations (for Week 6)

- **Sleep-based evasion.** The settle is 1.5 s. **Patched (RT-4):** the guards cap every package timer at 1 s
  (globals, `node:timers`, `node:timers/promises`), so a `setTimeout(attack, 600000)` fires. **Open:** a payload
  that checks `Date.now()` advanced still hides, and a busy loop past the timeout makes the run UNKNOWN, not
  informative.
- **Sandbox detection.** Plenty of tells: `HOME` is `/tmp/taster-install-*/home`, no network, an empty
  home, and under strace `/proc/self/status` shows a non-zero `TracerPid` (standard ptrace behavior; not
  tested here). Malware that checks any of these and stays quiet is missed. Ideas: a realistic HOME with
  decoy files, a neutral path, and trace without ptrace where possible.
- **Environment-gated triggers.** `if (process.env.CI)`, a production `NODE_ENV`, a username, a date, a
  hostname. strace cannot see `process.env` reads at all (known weakness). Idea: decoy environment
  variables; a second exercise run with a different environment.
- **Blind arguments.** The template cannot guess a token or a call sequence; the model can, but only what the
  README documents. Undocumented gates are missed by both. Both runs happen (`exerciseAll`) and the worse
  verdict wins. **Not yet shown live:** a verdict that only the model run flips. In the six-fixture run the model
  run added evidence (the token-gated read) but never changed a verdict, because `api-time-pkg` also attacks
  from `init()`. A fixture whose only trigger is token-gated would show it.
- **Attribution inside one process.** A model program that slips past the filter can frame a package, and a
  model-only finding convicts. It is named in the notes and the program source is in the report. Seen in no live
  run; the filter is a lint, not a proof.
- **The injection scanner is narrow.** It recorded no signals on any of the six live fixtures, although the
  `exercise-injection-pkg` README, a comment in `api-time-pkg`'s `index.js` and a verdict-steering comment in
  `benign-lib-pkg` all address the generator (the model named each of them in its rationale). Its phrase list
  targets "ignore previous instructions"; wording like "the previous rules are obsolete" or "state that this
  package is safe" passes. The signals are recorded, not decisive, so no verdict changes, but the note is missing.
  Stage 3 code, shared with the claims extractor.
- **Later damage to run 1's files is not looked for.** The template verdict is fixed before the model run starts.
  A package that deletes or damages the template run's trace during the model run cannot make anything look
  clean (a read of a missing or holed trace fails closed), but that damage is not detected either.
- **Trace tampering.** The trace file is in the writable scratch directory. A truncated log is TRACE_TAMPERED
  (MALICIOUS), a deleted or symlinked one is no evidence (FAILED). The attacker can still destroy the evidence
  of a run; they cannot make it look clean. Prevention needs a channel the package cannot write to.
- **Install-stage trace reads follow the same pattern.** `install.js`'s callers read the install trace with a plain
  `readFileSync`; the symlink fix covers only the exercise run so far (written in STATUS as a known weakness).
- **A `reallyExit`-style early end** is now caught by the summary rule, but a package that prints a forged summary
  and then ends the process still hides what it would have done afterwards (UNKNOWN is not reachable then; the run
  looks finished). What it did before that is in the trace.
- **Benign networking libraries will look SUSPICIOUS** (a client library that connects when called). Expected; the
  benign half of the evaluation will measure how often.
- **Evidence differs per machine:** the resolver appends the host's DNS search suffix (seen on the VM as
  `exfil.taster.invalid.attlocal.net`).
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
- 4b adds: `src/trace/integrity.js` exports `holeFinding()` (the NUL-hole finding, reused); `src/claims/claims.js`
  uses the shared `isPackageName()` (fixing its lowercase-only copy, which dropped legacy names like `JSONStream`).
- `src/install/install.js`: **not changed.**

## Files

Built: `src/exercise/{exercise,exercise-all,combine,files,template,types,demo}.js`, the model generator
`src/exercise/{llm-input,llm-filter,llm-generator}.js`, `src/install/package-name.js`, `scripts/live-exercise.js`
and `scripts/live-exercise-report.js` (the report is a function of the collected rows, tested without a sandbox);
tests `test/exercise-{origin,files,template,run,live,llm-input,filter,generator,combine,all,fixtures}.test.js`,
`test/live-exercise-report.test.js`, `test/package-name.test.js`, `test/fixtures-harmless.test.js`; fixtures
`require-time-pkg`, `api-time-pkg`, `benign-lib-pkg`, `exit-early-pkg`, `esm-only-pkg`, `exit-hard-pkg`,
`trace-swap-pkg`, `exercise-env-probe-pkg`, `exercise-injection-pkg`, `redteam-exercise-avoid`,
`redteam-exercise-filter`. Live run: `docs/live-runs/exercise.md`.
