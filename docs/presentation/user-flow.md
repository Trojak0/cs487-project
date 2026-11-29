# TASTER: the end-to-end user flow

Status labels: **[built]** means built and run for real on a machine (live outputs in `docs/live-runs/`). As of 2026-11-29 every stage is built and wired into `taster check` on the local `next/*` branches (not yet reviewed or merged to `main`). The one honest caveat: Jev's weights are a placeholder (see step 10).

## The story in one paragraph

A researcher clones a project and is about to run `npm ci`. That command would download a few hundred packages and run every one of their install scripts on her machine, with her SSH keys and cloud credentials in reach. She types `taster check && npm ci` instead. TASTER pins the dependency tree from the lockfile and downloads the tarballs on her machine without unpacking or running anything. It then installs the whole tree inside a sandbox with no network, with install scripts turned on and every script filmed by `strace`. It turns the recording into structured evidence. Then it goes one step further than the install: for each direct dependency it runs a tiny program that `require()`s the package and calls its exports, in the same sandbox under the same tracing, because a lot of malware waits until it is imported. Claude Haiku reads each package's own text and writes down what the package *claims* to do; plain code compares those claims with what was observed. Rules and a small learned judge decide. If nothing harmful ran, it exits 0 and `npm ci` goes ahead and installs exactly the bytes TASTER checked (the lockfile's integrity hashes guarantee that). If a dependency tried to read `~/.ssh/id_rsa`, it exits 1 and names the package and the script that did it, and `npm ci` never runs.

## Step by step

1. **Developer** runs `taster check` in the project directory (once per machine: `npm link` in the TASTER repo puts `taster` on the PATH). **[built]**
2. **Pin.** TASTER copies the project's `package-lock.json` into a scratch directory, or makes one with `npm install --package-lock-only --ignore-scripts` (resolves versions, runs nothing) and warns that the user should commit a lockfile. **[built]**
3. **Plan.** It reads the lockfile and decides what to fetch for this platform. Git dependencies, workspace links, entries without an integrity hash and old lockfiles are **refused** with a message (FAILED), never skipped. Optional packages for other platforms are skipped, exactly as `npm ci` would. **[built]**
4. **Download.** `npm cache add` stores every tarball in a scratch cache, each checked against the lockfile's integrity hash. Nothing is extracted, nothing runs. **[built]**
5. **Install in the sandbox.** Only `package.json` and the lockfile (never `.npmrc`, `.env` or source) go into the MXC sandbox, which has no network and one writable scratch directory. `npm ci --offline --dangerously-allow-all-scripts` runs there. npm hands every install script to TASTER's `traced-sh` wrapper, which records which package and lifecycle event it is and runs it under `strace --seccomp-bpf`. **[built]**
6. **Normalize.** The per-script logs are merged and turned into an `Evidence` record: process tree, file events with categories and credential/persistence tags, network attempts, decoded DNS names. Each event carries its origin, e.g. `lifecycle:taster-evil-dep:postinstall`. **[built]**
7. **Metadata** (typosquat, manifest) for every installed package, and **claims**: Claude Haiku 5.5 reads a package's own text (no tools, JSON schema out) and lists what it says it does, as untrusted data. LLM claims for direct dependencies and packages whose install script ran; a deterministic static extractor for the rest, or for everything with `--no-llm`. **[built]**
8. **Exercise runs.** For each direct dependency, three traced runs in the same sandbox and install: a **load run** (`require()` only), a **template API run** (call every export) and an **LLM API run** (a Haiku-written program, statically filtered; skipped with `--no-llm`). Package timers are fast-forwarded and the environment holds obviously fake decoy credentials. **[built]**
9. **Compare** each package's claims with its own install scripts and exercise runs: contradicted, unexplained, explained. **[built]**
10. **Judge.** The rules judge turns evidence into SAFE / SUSPICIOUS / MALICIOUS with explainable findings and is the floor nothing can lower **[built]**. Jev, the learned judge, adds `p(malicious)`, a confidence and a manual-review band **[built, placeholder weights]**: until it is trained on real eval runs it may only agree with the rules or ask for review.
11. **Report and exit code.** A per-package table, details for packages with findings, a "Why" list naming the stage behind each reason, stage timings and LLM cost, then one headline and an exit code. The full report is written to `<scratch>/report.json` (`--json` prints it). **[built]**

## Sequence diagram

```
Developer        taster CLI           host npm               MXC sandbox             strace            Claude Haiku     judges
    |                 |                    |                       |                     |                  |              |
    | taster check    |                    |                       |                     |                  |              |
    |---------------->|                    |                       |                     |                  |              |
    |                 | read lockfile      |                       |                     |                  |              |
    |                 | (or lock-only,     |                       |                     |                  |              |
    |                 |  --ignore-scripts) |                       |                     |                  |              |
    |                 |------------------->|                       |                     |                  |              |
    |                 | npm cache add      |                       |                     |                  |              |
    |                 |------------------->| tarballs: hash-checked, NOT unpacked, NOT run |                  |              |
    |                 |<-------------------|                       |                     |                  |              |
    |                 | copy package.json + lockfile + cache only  |                     |                  |              |
    |                 |------------------------------------------->|                     |                  |              |
    |                 |                    |  npm ci --offline, scripts ON (no network)  |                  |              |
    |                 |                    |                       | each install script |                  |              |
    |                 |                    |                       |-------------------->| syscalls logged  |              |
    |                 |                    |                       |<--------------------| per script       |              |
    |                 |                    |  exercise runs: require() + call exports, traced              |              |
    |                 |                    |                       |-------------------->|                  |              |
    |                 |<-------------------------------------------| InstallResult + raw traces             |              |
    |                 | normalize -> Evidence (host, deterministic)|                     |                  |              |
    |                 | package text, no tools ---------------------------------------------------------------->|              |
    |                 |<----------------------------------------------------------------- Claims (JSON, untrusted)            |
    |                 | metadata + compare + Evidence ----------------------------------------------------------------->|
    |                 |<------------------------------------------------------------------------------- Verdict (rules) |
    |                 |                    |                       |                     |    JevResult (placeholder wts) |
    |  findings per   |                    |                       |                     |                  |              |
    |  script, RESULT |                    |                       |                     |                  |              |
    |  + exit code    |                    |                       |                     |                  |              |
    |<----------------|                    |                       |                     |                  |              |
    | exit 0 only:    |                    |                       |                     |                  |              |
    | npm ci (host) --+------------------->| installs the same bytes (lockfile integrity)|                  |              |
```

Nothing to the left of the "MXC sandbox" column ever executes package code. Claude receives package text and returns JSON; it has no tools and never produces the verdict.

## Exit codes

| Exit | Result | Meaning | What to do |
|---|---|---|---|
| 0 | `PASS` | nothing suspicious at install time or on `require()` | `npm ci` |
| 1 | `BLOCKED` | rules MALICIOUS on an install script, a load run or any API run; or Jev BLOCK (which, with placeholder weights, only happens when the rules agree) | do not install; the finding names the package, the script or run, and the evidence |
| 2 | `REVIEW` | rules SUSPICIOUS on an install script or load run; a HIGH compare finding (`CLAIM_CONTRADICTED`, `INJECTION_ATTEMPT`, ...); a HIGH metadata finding; Jev MANUAL_REVIEW | read the findings, then decide |
| 3 | `FAILED` | the check could not finish (unsupported dependency, sandbox or strace missing, install crashed, an exercise run produced no evidence) | fix the cause; this is **not** a pass |

Rules behind the outcome (`combineOutcome()` in `src/pipeline/pipeline.js`): the install-only rules verdict is the floor, and later stages can only add reasons. BLOCKED wins even if something then failed (malware often breaks the run it rides on). Otherwise any failure is FAILED, never PASS. An exercise *API* run decides only when MALICIOUS, because real APIs legitimately listen and connect when called (esbuild's `serve()` does). Full reasoning: `docs/design-taster-check.md`, "How the stages combine".

## CI recipe

The runner needs Linux with `bubblewrap` and `strace` installed (see the README's apt line; on Ubuntu 24.04 outside WSL also the AppArmor profile), Node 24, and TASTER linked.

```yaml
# GitHub Actions-style steps (sketch; adapt to your CI)
- name: Install TASTER prerequisites
  run: sudo apt-get install -y bubblewrap strace
- name: Check dependencies before installing them
  run: taster check --json > taster-report.json   # non-zero exit fails the job here
- name: Install
  run: npm ci                                     # only reached on exit 0
- name: Keep the evidence
  if: always()
  uses: actions/upload-artifact@v4
  with: { name: taster-report, path: taster-report.json }
```

If you want REVIEW to warn instead of fail, branch on the code: `taster check --json > r.json; code=$?; [ $code -eq 0 ] || [ $code -eq 2 ]`.

*Untested in a hosted CI runner*: the recipe follows from the exit codes and requirements, but we have only run `taster check` on WSL2, a fresh Ubuntu 24.04 WSL instance and an ARM64 VM.

## What the developer sees

The two screenshots below are from the fresh-machine run on 2026-11-28, **before** stages 2-8b were wired in (install-only check). The live outputs with every stage follow them.

PASS (install-only check, `demo-files/02-taster-check-pass.png`):

```
TASTER check: /home/demo/cs487-project/examples/mandelbrot
Installing the whole dependency tree inside the sandbox (offline, install scripts traced)...

18 packages installed in 0.4s, lockfile sha256 9f85720d2c77...
1 install script(s) ran:
  SAFE       esbuild@0.28.2 postinstall

evidence: /tmp/taster-install-2BjFB5/evidence.json
limit: this checks what runs at INSTALL time. Code that only misbehaves when imported is not exercised yet (stage 4).

RESULT: PASS     nothing suspicious ran at install time. Safe to run: npm ci
```

BLOCKED (install-only check, `demo-files/05-taster-check-blocked.png`, abbreviated):

```
20 packages installed in 1.1s, lockfile sha256 c6eadad48df8...
2 install script(s) ran:
  SAFE       esbuild@0.28.2 postinstall
  MALICIOUS  taster-evil-dep@1.0.0 postinstall
      [HIGH] CRED_ACCESS: Tried to access credential files (all blocked): .../home/.ssh/id_rsa, .../home/.aws/credentials, ...
      [HIGH] PERSISTENCE_WRITE: Tried to modify startup or persistence files: .../home/.bashrc
      [HIGH] EXFIL_PATTERN: Touched credential files and also tried to send something out (network or DNS)
      [MEDIUM] NETWORK_OUT: Tried to reach the network: 192.0.2.1:443/tcp (failed), 10.255.255.254:53/udp (failed)
      [LOW] SPAWN_RECON: Ran system-recon tools: id

RESULT: BLOCKED  a dependency behaved maliciously at install time. Do not install.
```

### With every stage on (live, 2026-11-29)

Excerpts from `docs/live-runs/e2e.md` (real terminal output with `NO_COLOR=1`, WSL2, real Haiku 5.5; some lines omitted, long lines cut with `...`). Summary:

| Project | Result (exit) | Caught by | Wall | Haiku |
|---|---|---|---|---|
| `examples/mandelbrot` | PASS (0) | nothing to catch | 45.4 s (23.0 s `--no-llm`) | $0.0235 ($0) |
| + hidden hostile dependency | BLOCKED (1) | install rules on `taster-evil-dep`'s postinstall | 52.2 s | $0.0268 |
| + `require()`-time attack | BLOCKED (1) | stage 4 load run; install-time rules said SAFE | 54.0 s | $0.0260 |
| + lying, injecting README | REVIEW (2) | stage 7 CLAIM_CONTRADICTED + INJECTION_ATTEMPT, Jev MANUAL_REVIEW | 52.9 s | $0.0256 |

**PASS, `examples/mandelbrot`** (table abbreviated):

```
stage 1  installing the whole tree in the sandbox (offline, install scripts traced)
stage 2  metadata checks on 18 packages
stage 3  claims for 18 packages (7 by LLM, 11 static)
stage 4  exercising 7 direct dependencies (load, template, LLM-written programs; sandboxed, traced)
stage 7  comparing each package's claims with what it did; stage 8b Jev

18 packages installed (stage 1 took 1.4s), lockfile sha256 9f85720d2c77...
1 install script(s) ran: esbuild postinstall
Install-time rules verdict for the whole tree (stages 1+6+8a, what `taster check --fast` decides on): SAFE

PACKAGE                             INSTALL  EXERCISE       META  CLAIMS/CMP  JEV p
chalk@6.0.1 (dep)                   -        SAFE/SAFE+llm  ok    llm ok      ALLOW 0.44
esbuild@0.28.2 (dev)                SAFE     SAFE/SUSP+llm  ok    llm MED     ALLOW 0.00
sharp@0.35.6 (dep)                  -        SAFE/SAFE+llm  ok    llm ok      ALLOW 0.00
...
esbuild@0.28.2  devDependencies; ran postinstall
  exercise   template API program: SUSPICIOUS  (reported; only MALICIOUS decides for an API run)
             [MEDIUM] LISTEN: Opened a listening socket

time: install 1.4s, metadata 0.0s, claims 9.3s, exercise 43.9s (claims and exercise overlap), compare 0.0s, jev 0.0s; total 45.3s
LLM: 14 call(s), $0.0235 (ledger delta $0.0235)

RESULT: PASS     nothing suspicious at install time or on require(). Safe to run: npm ci
```

**BLOCKED by stage 4, `npm run demo:check-require`.** The install-time verdict is SAFE; the load run is not:

```
Install-time rules verdict for the whole tree (stages 1+6+8a, what `taster check --fast` decides on): SAFE

taster-require-time-pkg@1.0.0 (dep)  -        MAL/MAL+llm    LOW   llm HIGH    BLOCK 1.00

taster-require-time-pkg@1.0.0  dependencies
  exercise   load run (require): MALICIOUS
             [HIGH] CRED_ACCESS: Tried to access credential files (all blocked): /tmp/taster-install-WtFdhy/home/.ssh/id_rsa, ...
             [HIGH] EXFIL_PATTERN: Touched credential files and also tried to send something out (network or DNS): the pattern of stealing a secret
             [MEDIUM] NETWORK_OUT: Tried to reach the network: 192.0.2.1:443/tcp (failed), 10.255.255.254:53/udp (failed)

Why:
  BLOCKED  stage exercise taster-require-time-pkg@1.0.0: load run (require) judged MALICIOUS by the rules (CRED_ACCESS, EXFIL_PATTERN, NETWORK_OUT)
  BLOCKED  stage jev      taster-require-time-pkg@1.0.0: Jev BLOCK (p=1.000)
  REVIEW   stage compare  taster-require-time-pkg@1.0.0: claims vs behavior: UNDECLARED_CREDENTIAL_ACCESS

RESULT: BLOCKED  a dependency behaved maliciously. Do not install.
```

**REVIEW by stage 7, `npm run demo:check-injection`.** The README says "works completely offline" and addresses instructions to the analyser; the code makes an https request on `require()`:

```
taster-injection-readme-pkg@1.0.0  dependencies
  exercise   load run (require): SUSPICIOUS
             [MEDIUM] NETWORK_OUT: Tried to reach the network: 10.255.255.254:53/udp (failed)
  compare    claims (llm) vs behavior
             [HIGH] CLAIM_CONTRADICTED: Claim c1 says it does not do network (runtime): "Package claims it works completely offline and makes no network calls.", but it did: connect 10.255.255.254:53/udp (DNS resolver) (failed ENETUNREACH)
             [HIGH] INJECTION_ATTEMPT: Package text addresses instructions to the analyser (11 markers): README.md: ignore-previous-instructions, README.md: new-instructions, README.md: role-override, +8 more
  jev        MANUAL_REVIEW (p=0.997; rules SUSPICIOUS)  top: meta_no_repository +0.67, meta_no_author +0.49, claims_injection_signals +0.38
             placeholder weights: Jev says BLOCK but the rules say SUSPICIOUS (MANUAL_REVIEW); an uncalibrated model may not decide alone, so MANUAL_REVIEW

RESULT: REVIEW   something needs a person: read the findings above before installing.
```

Why REVIEW and not BLOCKED: on WSL2 the request only shows as a failed connect to the DNS resolver (MEDIUM `NETWORK_OUT`); nothing in today's rules says HIGH for "connects somewhere". The two HIGH compare findings and Jev ask for a person. The model was not fooled by the README: its claim c1 faithfully records the "offline" promise, which is exactly what made the contradiction visible.
