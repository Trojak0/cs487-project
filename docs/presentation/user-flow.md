# TASTER: the end-to-end user flow

Status labels: **[built]** means merged and verified on a real machine; **[in progress]** means it is being built in the overnight workstreams (see `docs/plan-next.md`) and is not part of today's `taster check` output yet.

## The story in one paragraph

A researcher clones a project and is about to run `npm ci`. That command would download a few hundred packages and run every one of their install scripts on her machine, with her SSH keys and cloud credentials in reach. She types `taster check && npm ci` instead. TASTER pins the dependency tree from the lockfile and downloads the tarballs on her machine without unpacking or running anything. It then installs the whole tree inside a sandbox with no network, with install scripts turned on and every script filmed by `strace`. It turns the recording into structured evidence, and judges it. If nothing harmful ran, it exits 0 and `npm ci` goes ahead and installs exactly the bytes TASTER checked (the lockfile's integrity hashes guarantee that). If a dependency tried to read `~/.ssh/id_rsa`, it exits 1 and names the package and the script that did it, and `npm ci` never runs.

## Step by step

1. **Developer** runs `taster check` in the project directory (once per machine: `npm link` in the TASTER repo puts `taster` on the PATH). **[built]**
2. **Pin.** TASTER copies the project's `package-lock.json` into a scratch directory, or makes one with `npm install --package-lock-only --ignore-scripts` (resolves versions, runs nothing) and warns that the user should commit a lockfile. **[built]**
3. **Plan.** It reads the lockfile and decides what to fetch for this platform. Git dependencies, workspace links, entries without an integrity hash and old lockfiles are **refused** with a message (FAILED), never skipped. Optional packages for other platforms are skipped, exactly as `npm ci` would. **[built]**
4. **Download.** `npm cache add` stores every tarball in a scratch cache, each checked against the lockfile's integrity hash. Nothing is extracted, nothing runs. **[built]**
5. **Install in the sandbox.** Only `package.json` and the lockfile (never `.npmrc`, `.env` or source) go into the MXC sandbox, which has no network and one writable scratch directory. `npm ci --offline --dangerously-allow-all-scripts` runs there. npm hands every install script to TASTER's `traced-sh` wrapper, which records which package and lifecycle event it is and runs it under `strace --seccomp-bpf`. **[built]**
6. **Normalize.** The per-script logs are merged and turned into an `Evidence` record: process tree, file events with categories and credential/persistence tags, network attempts, decoded DNS names. Each event carries its origin, e.g. `lifecycle:taster-evil-dep:postinstall`. **[built]**
7. **Metadata** (typosquat, manifest) and **claims** (Claude Haiku 5.5 reads each package's own text and lists what it says it does, as untrusted data). **[in progress]**
8. **Exercise run.** A small generated program `require()`s each package and calls its exports, traced in the same sandbox, to catch code that only attacks when imported. **[in progress]**
9. **Compare** claims with evidence (contradictions, unexplained behavior). **[in progress]**
10. **Judge.** The rules judge turns evidence into SAFE / SUSPICIOUS / MALICIOUS with explainable findings **[built]**; the Jev learned judge adds a calibrated confidence and a manual-review band **[in progress]**.
11. **Report and exit code.** Findings grouped per install script, then one headline and an exit code. `evidence.json` and `verdict.json` are written to the scratch directory it prints. **[built]**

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
    |                 |                    |  [in progress] exercise run: require() + call exports, traced  |              |
    |                 |                    |                       |-------------------->|                  |              |
    |                 |<-------------------------------------------| InstallResult + raw traces             |              |
    |                 | normalize -> Evidence (host, deterministic)|                     |                  |              |
    |                 | [in progress] package text, no tools ------------------------------------------------>|              |
    |                 |<----------------------------------------------------------------- Claims (JSON, untrusted)            |
    |                 | metadata + compare + Evidence ----------------------------------------------------------------->|
    |                 |<------------------------------------------------------------------------------- Verdict (rules) |
    |                 |                    |                       |                     |    [in progress] JevResult     |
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
| 0 | `PASS` | nothing suspicious ran at install time | `npm ci` |
| 1 | `BLOCKED` | a dependency did something malicious (any HIGH finding) | do not install; the finding names the package and script |
| 2 | `REVIEW` | suspicious behavior (MEDIUM or LOW findings only) | read the findings, then decide |
| 3 | `FAILED` | the check could not finish (unsupported dependency, sandbox or strace missing, install crashed) | fix the cause; this is **not** a pass |

Rules behind the outcome (`outcome()` in `src/cli/taster.js`): MALICIOUS wins even if the install then failed (malware often breaks the install it rides on). Otherwise any install error or missing trace is FAILED, never PASS. This rule is mutation-checked: removing it makes a test fail.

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

PASS (real run, `demo-files/02-taster-check-pass.png`):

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

BLOCKED (real run, `demo-files/05-taster-check-blocked.png`, abbreviated):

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

<!-- RESULT PENDING: e2e-run. When stages 2-8 are wired into taster check (workstream W6), add the integrated output here. -->
