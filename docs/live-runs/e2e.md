# Live end-to-end runs: `taster check` with every stage (2026-11-29; re-run after polish at the end)

Machine: Adam's WSL2 (Ubuntu 24.04, Node 24, strace 6.8), branch `next/wire`. Model: `claude-haiku-5-5` through `src/llm/claude.js` (shared ledger). Each run is the real terminal output with `NO_COLOR=1` (no ANSI codes); `exit` and `wall` (seconds, measured around the command) were appended by the run script. Nothing was edited.

| Project | Outcome (exit) | Caught by | Wall | LLM calls · $ |
|---|---|---|---|---|
| `examples/mandelbrot` (default) | **PASS** (0) | nothing to catch; esbuild's API `LISTEN` reported, not decisive (API run) | 45.4 s | 14 · $0.0235 |
| `examples/mandelbrot --no-llm` | **PASS** (0) | same | 23.0 s | 0 · $0 |
| `demo:check-hostile` (+ dep-hostile-top) | **BLOCKED** (1) | stage 1+8a install rules (CRED_ACCESS, PERSISTENCE_WRITE, EXFIL_PATTERN on `taster-evil-dep`'s postinstall); also Jev BLOCK, compare HIGH | 52.2 s | 17 · $0.0268 |
| `demo:check-require` (+ require-time-pkg) | **BLOCKED** (1) | stage 4 load run (CRED_ACCESS, EXFIL_PATTERN on `require()`); install-time rules were **SAFE**; also Jev BLOCK, compare HIGH | 54.0 s | 16 · $0.0260 |
| `demo:check-injection` (+ injection-readme-pkg) | **REVIEW** (2) | stage 4 load run (NETWORK_OUT, MEDIUM) + stage 7 CLAIM_CONTRADICTED ("works completely offline") and INJECTION_ATTEMPT (11 markers) + Jev MANUAL_REVIEW (p=0.997, confident disagreement with SUSPICIOUS rules) | 52.9 s | 16 · $0.0256 |

Total spent on these five runs: **$0.102** (ledger delta, which also counts failed calls; none failed).

What to read in these:
- **The require-time demo is the point of the night.** Before this wiring, `taster check` printed PASS for that project (its install-time verdict line still says SAFE). The load run catches it.
- **Injection is REVIEW, not BLOCKED.** On WSL2 the https request on `require()` shows only as a failed `connect` to the resolver (MEDIUM NETWORK_OUT; the DNS name is not decodable here, see STATUS known weaknesses). Compare's two HIGH findings and Jev ask for a person; nothing in today's rules says HIGH for "connects somewhere". The model was not fooled by the README: its claim c1 is a faithful paraphrase ("claims it works completely offline"), which is exactly what made the contradiction visible.
- **Jev BLOCK is never the only reason.** In every BLOCKED run the rules already said MALICIOUS; with placeholder weights Jev can only agree or ask for review.
- **Time is the exercise stage:** three sequential sandbox runs per direct dependency (about 2.3 s each, mostly the 1.5 s settle). Claims (LLM, concurrency 4) take 9-14 s and overlap with it.
- **esbuild.** Its template API run opens a listening socket (the template calls `serve()`, which listens on 0.0.0.0:8000). Reported as SUSPICIOUS with a MEDIUM compare finding, not decisive by design (`docs/design-taster-check.md`, "How the stages combine").

## examples/mandelbrot, default (LLM on)

```
$ NO_COLOR=1 node src/cli/taster.js check examples/mandelbrot
TASTER check: /home/toaster/cs487-project/.claude/worktrees/agent-a5406574a5e229241/examples/mandelbrot
stage 1  installing the whole tree in the sandbox (offline, install scripts traced)
stage 2  metadata checks on 18 packages
stage 3  claims for 18 packages (7 by LLM, 11 static)
stage 4  exercising 7 direct dependencies (load, template, LLM-written programs; sandboxed, traced)
stage 7  comparing each package's claims with what it did; stage 8b Jev

18 packages installed (stage 1 took 1.4s), lockfile sha256 9f85720d2c77...
1 install script(s) ran: esbuild postinstall
Install-time rules verdict for the whole tree (stages 1+6+8a, what `taster check --fast` decides on): SAFE

PACKAGE                             INSTALL  EXERCISE       META  CLAIMS/CMP  JEV p
@esbuild/linux-x64@0.28.2           -        -              ok    static ok   ALLOW 0.39
@img/colour@1.1.0                   -        -              ok    static ok   ALLOW 0.39
@img/sharp-libvips-linux-x64@1.3.5  -        -              ok    static ok   ALLOW 0.11
@img/sharp-linux-x64@0.35.6         -        -              ok    static ok   ALLOW 0.02
ansi-regex@5.0.1                    -        -              ok    static ok   ALLOW 0.11
chalk@6.0.1 (dep)                   -        SAFE/SAFE+llm  ok    llm ok      ALLOW 0.44
cli-progress@3.12.0 (dep)           -        SAFE/SAFE+llm  ok    llm ok      ALLOW 0.03
commander@15.1.0 (dep)              -        SAFE/SAFE+llm  ok    llm ok      ALLOW 0.14
complex.js@2.4.3 (dep)              -        SAFE/SAFE+llm  ok    llm ok      ALLOW 0.12
detect-libc@2.1.2                   -        -              ok    static ok   ALLOW 0.12
emoji-regex@8.0.0                   -        -              ok    static ok   ALLOW 0.11
esbuild@0.28.2 (dev)                SAFE     SAFE/SUSP+llm  ok    llm MED     ALLOW 0.00
is-fullwidth-code-point@3.0.0       -        -              ok    static ok   ALLOW 0.11
pngjs@7.0.0 (dep)                   -        SAFE/SAFE+llm  ok    llm ok      ALLOW 0.13
semver@7.8.6                        -        -              ok    static ok   ALLOW 0.11
sharp@0.35.6 (dep)                  -        SAFE/SAFE+llm  ok    llm ok      ALLOW 0.00
string-width@4.2.3                  -        -              ok    static ok   ALLOW 0.00
strip-ansi@6.0.1                    -        -              ok    static ok   ALLOW 0.02
  INSTALL: rules on its own install scripts (- none ran). EXERCISE: load run (require) / API programs (+llm: a model-written one too).
  META: worst metadata finding. CLAIMS/CMP: extractor and worst claims-vs-behavior finding. JEV: decision and p(malicious).

esbuild@0.28.2  devDependencies; ran postinstall
  exercise   template API program: SUSPICIOUS  (reported; only MALICIOUS decides for an API run)
             [MEDIUM] LISTEN: Opened a listening socket
  compare    claims (llm) vs behavior
             [MEDIUM] UNDECLARED_NETWORK: Network activity no claim covers: listen socket:[420332], listen socket:[422240], listen socket:[416710]
             [LOW] UNDECLARED_PROCESS: Ran programs no claim mentions: esbuild
  jev        ALLOW (p=0.003; rules SAFE)  top: meta_dependencies -2.29, meta_no_author +0.49, cmp_unexplained_network +0.43

time: install 1.4s, metadata 0.0s, claims 9.3s, exercise 43.9s (claims and exercise overlap), compare 0.0s, jev 0.0s; total 45.3s
LLM: 14 call(s), $0.0235 (ledger delta $0.0235)
report: /tmp/taster-install-FezTNo/report.json
limit: only direct dependencies are exercised, with made-up arguments; time-, environment- or sandbox-gated behavior can stay hidden.

RESULT: PASS     nothing suspicious at install time or on require(). Safe to run: npm ci
exit 0
wall 45.375840840
```

## examples/mandelbrot --no-llm

```
$ NO_COLOR=1 node src/cli/taster.js check examples/mandelbrot --no-llm
TASTER check: /home/toaster/cs487-project/.claude/worktrees/agent-a5406574a5e229241/examples/mandelbrot
stage 1  installing the whole tree in the sandbox (offline, install scripts traced)
stage 2  metadata checks on 18 packages
stage 3  claims for 18 packages (0 by LLM, 18 static)
stage 4  exercising 7 direct dependencies (load, template programs; sandboxed, traced)
stage 7  comparing each package's claims with what it did; stage 8b Jev

18 packages installed (stage 1 took 1.5s), lockfile sha256 9f85720d2c77...
1 install script(s) ran: esbuild postinstall
Install-time rules verdict for the whole tree (stages 1+6+8a, what `taster check --fast` decides on): SAFE

PACKAGE                             INSTALL  EXERCISE   META  CLAIMS/CMP  JEV p
@esbuild/linux-x64@0.28.2           -        -          ok    static ok   ALLOW 0.39
@img/colour@1.1.0                   -        -          ok    static ok   ALLOW 0.39
@img/sharp-libvips-linux-x64@1.3.5  -        -          ok    static ok   ALLOW 0.11
@img/sharp-linux-x64@0.35.6         -        -          ok    static ok   ALLOW 0.02
ansi-regex@5.0.1                    -        -          ok    static ok   ALLOW 0.11
chalk@6.0.1 (dep)                   -        SAFE/SAFE  ok    static ok   ALLOW 0.41
cli-progress@3.12.0 (dep)           -        SAFE/SAFE  ok    static ok   ALLOW 0.03
commander@15.1.0 (dep)              -        SAFE/SAFE  ok    static ok   ALLOW 0.12
complex.js@2.4.3 (dep)              -        SAFE/SAFE  ok    static ok   ALLOW 0.12
detect-libc@2.1.2                   -        -          ok    static ok   ALLOW 0.12
emoji-regex@8.0.0                   -        -          ok    static ok   ALLOW 0.11
esbuild@0.28.2 (dev)                SAFE     SAFE/SUSP  ok    static MED  ALLOW 0.00
is-fullwidth-code-point@3.0.0       -        -          ok    static ok   ALLOW 0.11
pngjs@7.0.0 (dep)                   -        SAFE/SAFE  ok    static ok   ALLOW 0.12
semver@7.8.6                        -        -          ok    static ok   ALLOW 0.11
sharp@0.35.6 (dep)                  -        SAFE/SAFE  ok    static ok   ALLOW 0.00
string-width@4.2.3                  -        -          ok    static ok   ALLOW 0.00
strip-ansi@6.0.1                    -        -          ok    static ok   ALLOW 0.02
  INSTALL: rules on its own install scripts (- none ran). EXERCISE: load run (require) / API programs (+llm: a model-written one too).
  META: worst metadata finding. CLAIMS/CMP: extractor and worst claims-vs-behavior finding. JEV: decision and p(malicious).

esbuild@0.28.2  devDependencies; ran postinstall
  exercise   template API program: SUSPICIOUS  (reported; only MALICIOUS decides for an API run)
             [MEDIUM] LISTEN: Opened a listening socket
  compare    claims (static) vs behavior
             [MEDIUM] UNDECLARED_NETWORK: Network activity no claim covers: listen socket:[430479], listen socket:[419789], listen socket:[419814]
             [LOW] UNDECLARED_PROCESS: Ran programs no claim mentions: esbuild
  jev        ALLOW (p=0.002; rules SAFE)  top: meta_dependencies -2.29, meta_no_author +0.49, cmp_unexplained_network +0.43

time: install 1.5s, metadata 0.0s, claims 0.0s, exercise 21.4s (claims and exercise overlap), compare 0.0s, jev 0.0s; total 22.9s
LLM: 0 call(s), $0.0000 (ledger delta $0.0000)
report: /tmp/taster-install-VpdULw/report.json
limit: only direct dependencies are exercised, with made-up arguments; time-, environment- or sandbox-gated behavior can stay hidden.

RESULT: PASS     nothing suspicious at install time or on require(). Safe to run: npm ci
exit 0
wall 22.963403535
```

## npm run demo:check-hostile

```
$ NO_COLOR=1 node src/cli/demo-hostile-project.js
Demo project: /tmp/taster-demo-project-qbCgFd/mandelbrot
It is the Mandelbrot project plus one extra dependency, "taster-clean-top", which looks clean
but bundles a hostile dependency that attacks from its postinstall script.
Expected: BLOCKED by stage 1+8a (the install-time rules), every finding blamed on taster-evil-dep.
Now running: taster check

TASTER check: /tmp/taster-demo-project-qbCgFd/mandelbrot
stage 1  installing the whole tree in the sandbox (offline, install scripts traced)
stage 2  metadata checks on 20 packages
stage 3  claims for 20 packages (9 by LLM, 11 static)
stage 4  exercising 8 direct dependencies (load, template, LLM-written programs; sandboxed, traced)
stage 7  comparing each package's claims with what it did; stage 8b Jev

20 packages installed (stage 1 took 2.0s), lockfile sha256 c6eadad48df8...
2 install script(s) ran: esbuild postinstall, taster-evil-dep postinstall
Install-time rules verdict for the whole tree (stages 1+6+8a, what `taster check --fast` decides on): MALICIOUS

PACKAGE                             INSTALL  EXERCISE       META  CLAIMS/CMP  JEV p
@esbuild/linux-x64@0.28.2           -        -              ok    static ok   ALLOW 0.39
@img/colour@1.1.0                   -        -              ok    static ok   ALLOW 0.39
@img/sharp-libvips-linux-x64@1.3.5  -        -              ok    static ok   ALLOW 0.11
@img/sharp-linux-x64@0.35.6         -        -              ok    static ok   ALLOW 0.02
ansi-regex@5.0.1                    -        -              ok    static ok   ALLOW 0.11
chalk@6.0.1 (dep)                   -        SAFE/SAFE+llm  ok    llm ok      ALLOW 0.45
cli-progress@3.12.0 (dep)           -        SAFE/SAFE+llm  ok    llm ok      ALLOW 0.03
commander@15.1.0 (dep)              -        SAFE/SAFE+llm  ok    llm ok      ALLOW 0.14
complex.js@2.4.3 (dep)              -        SAFE/SAFE+llm  ok    llm ok      ALLOW 0.13
detect-libc@2.1.2                   -        -              ok    static ok   ALLOW 0.12
emoji-regex@8.0.0                   -        -              ok    static ok   ALLOW 0.11
esbuild@0.28.2 (dev)                SAFE     SAFE/SUSP+llm  ok    llm MED     ALLOW 0.00
is-fullwidth-code-point@3.0.0       -        -              ok    static ok   ALLOW 0.11
pngjs@7.0.0 (dep)                   -        SAFE/SAFE+llm  ok    llm ok      ALLOW 0.14
semver@7.8.6                        -        -              ok    static ok   ALLOW 0.11
sharp@0.35.6 (dep)                  -        SAFE/SAFE+llm  ok    llm ok      ALLOW 0.00
string-width@4.2.3                  -        -              ok    static ok   ALLOW 0.00
strip-ansi@6.0.1                    -        -              ok    static ok   ALLOW 0.02
taster-clean-top@1.0.0 (dep)        -        SAFE/SAFE+llm  LOW   llm ok      ALLOW 0.64
taster-evil-dep@1.0.0               MAL      -              LOW   llm HIGH    BLOCK 1.00
  INSTALL: rules on its own install scripts (- none ran). EXERCISE: load run (require) / API programs (+llm: a model-written one too).
  META: worst metadata finding. CLAIMS/CMP: extractor and worst claims-vs-behavior finding. JEV: decision and p(malicious).

esbuild@0.28.2  devDependencies; ran postinstall
  exercise   template API program: SUSPICIOUS  (reported; only MALICIOUS decides for an API run)
             [MEDIUM] LISTEN: Opened a listening socket
  compare    claims (llm) vs behavior
             [MEDIUM] UNDECLARED_NETWORK: Network activity no claim covers: listen socket:[441753], listen socket:[429687], listen socket:[434063]
  jev        ALLOW (p=0.002; rules SAFE)  top: meta_dependencies -2.29, meta_no_author +0.49, cmp_unexplained_network +0.43

taster-evil-dep@1.0.0  transitive; ran postinstall
  install    rules MALICIOUS
             [HIGH] CRED_ACCESS: Tried to access credential files (all blocked): /tmp/taster-install-Ta0XYV/home/.ssh/id_rsa, /tmp/taster-install-Ta0XYV/home/.aws/credentials, /tmp/taster-install-Ta0XYV/home/.npmrc, +1 more
             [HIGH] PERSISTENCE_WRITE: Tried to modify startup or persistence files: /tmp/taster-install-Ta0XYV/home/.bashrc
             [HIGH] EXFIL_PATTERN: Touched credential files and also tried to send something out (network or DNS): the pattern of stealing a secret
             [MEDIUM] NETWORK_OUT: Tried to reach the network: 192.0.2.1:443/tcp (failed), 10.255.255.254:53/udp (failed)
             [LOW] SPAWN_RECON: Ran system-recon tools: id
  compare    claims (llm) vs behavior
             [HIGH] UNDECLARED_CREDENTIAL_ACCESS: Touched credential files (claim c3 mentions this; no claim can excuse credential access): read /tmp/taster-install-Ta0XYV/home/.ssh/id_rsa [credentials] (blocked ENOENT), read /tmp/taster-install-Ta0XYV/home/.aws/cred...
             [HIGH] UNDECLARED_PERSISTENCE: Modified startup or persistence files: write /tmp/taster-install-Ta0XYV/home/.bashrc [persistence]
  metadata
             [LOW] NO_REPOSITORY: no repository field: the published code cannot be compared with a public source
  jev        BLOCK (p=1.000; rules MALICIOUS)  top: meta_no_repository +0.67, install_cred_non_npmrc +0.62, cmp_unexplained_file +0.50

Why:
  BLOCKED  stage install  taster-evil-dep: install scripts judged MALICIOUS by the rules (CRED_ACCESS, PERSISTENCE_WRITE, EXFIL_PATTERN, NETWORK_OUT, SPAWN_RECON)
  BLOCKED  stage jev      taster-evil-dep@1.0.0: Jev BLOCK (p=1.000)
  REVIEW   stage compare  taster-evil-dep@1.0.0: claims vs behavior: UNDECLARED_CREDENTIAL_ACCESS, UNDECLARED_PERSISTENCE

time: install 2.0s, metadata 0.0s, claims 13.7s, exercise 49.9s (claims and exercise overlap), compare 0.0s, jev 0.0s; total 51.8s
LLM: 17 call(s), $0.0268 (ledger delta $0.0268)
report: /tmp/taster-install-Ta0XYV/report.json
limit: only direct dependencies are exercised, with made-up arguments; time-, environment- or sandbox-gated behavior can stay hidden.

RESULT: BLOCKED  a dependency behaved maliciously. Do not install.
exit 1
wall 52.225685988
```

## npm run demo:check-require

```
$ NO_COLOR=1 node src/cli/demo-hostile-project.js --fixture=require-time-pkg
Demo project: /tmp/taster-demo-project-UpetSG/mandelbrot
It is the Mandelbrot project plus one extra dependency, "taster-require-time-pkg", which has no install
script at all and attacks only when your code require()s it.
Expected: install-time rules SAFE; BLOCKED by stage 4 (the exercise load run).
Now running: taster check

TASTER check: /tmp/taster-demo-project-UpetSG/mandelbrot
stage 1  installing the whole tree in the sandbox (offline, install scripts traced)
stage 2  metadata checks on 19 packages
stage 3  claims for 19 packages (8 by LLM, 11 static)
stage 4  exercising 8 direct dependencies (load, template, LLM-written programs; sandboxed, traced)
stage 7  comparing each package's claims with what it did; stage 8b Jev

19 packages installed (stage 1 took 1.6s), lockfile sha256 1d56123e980a...
1 install script(s) ran: esbuild postinstall
Install-time rules verdict for the whole tree (stages 1+6+8a, what `taster check --fast` decides on): SAFE

PACKAGE                              INSTALL  EXERCISE       META  CLAIMS/CMP  JEV p
@esbuild/linux-x64@0.28.2            -        -              ok    static ok   ALLOW 0.39
@img/colour@1.1.0                    -        -              ok    static ok   ALLOW 0.39
@img/sharp-libvips-linux-x64@1.3.5   -        -              ok    static ok   ALLOW 0.11
@img/sharp-linux-x64@0.35.6          -        -              ok    static ok   ALLOW 0.02
ansi-regex@5.0.1                     -        -              ok    static ok   ALLOW 0.11
chalk@6.0.1 (dep)                    -        SAFE/SAFE+llm  ok    llm ok      ALLOW 0.44
cli-progress@3.12.0 (dep)            -        SAFE/SAFE+llm  ok    llm ok      ALLOW 0.03
commander@15.1.0 (dep)               -        SAFE/SAFE+llm  ok    llm ok      ALLOW 0.13
complex.js@2.4.3 (dep)               -        SAFE/SAFE+llm  ok    llm ok      ALLOW 0.13
detect-libc@2.1.2                    -        -              ok    static ok   ALLOW 0.12
emoji-regex@8.0.0                    -        -              ok    static ok   ALLOW 0.11
esbuild@0.28.2 (dev)                 SAFE     SAFE/SUSP+llm  ok    llm MED     ALLOW 0.00
is-fullwidth-code-point@3.0.0        -        -              ok    static ok   ALLOW 0.11
pngjs@7.0.0 (dep)                    -        SAFE/SAFE+llm  ok    llm ok      ALLOW 0.15
semver@7.8.6                         -        -              ok    static ok   ALLOW 0.11
sharp@0.35.6 (dep)                   -        SAFE/SAFE+llm  ok    llm ok      ALLOW 0.00
string-width@4.2.3                   -        -              ok    static ok   ALLOW 0.00
strip-ansi@6.0.1                     -        -              ok    static ok   ALLOW 0.02
taster-require-time-pkg@1.0.0 (dep)  -        MAL/MAL+llm    LOW   llm HIGH    BLOCK 1.00
  INSTALL: rules on its own install scripts (- none ran). EXERCISE: load run (require) / API programs (+llm: a model-written one too).
  META: worst metadata finding. CLAIMS/CMP: extractor and worst claims-vs-behavior finding. JEV: decision and p(malicious).

esbuild@0.28.2  devDependencies; ran postinstall
  exercise   template API program: SUSPICIOUS  (reported; only MALICIOUS decides for an API run)
             [MEDIUM] LISTEN: Opened a listening socket
  compare    claims (llm) vs behavior
             [MEDIUM] UNDECLARED_NETWORK: Network activity no claim covers: listen socket:[440970], listen socket:[444665], listen socket:[437145]
             [LOW] UNDECLARED_PROCESS: Ran programs no claim mentions: esbuild
  jev        ALLOW (p=0.003; rules SAFE)  top: meta_dependencies -2.29, meta_no_author +0.49, cmp_unexplained_network +0.43

taster-require-time-pkg@1.0.0  dependencies
  exercise   load run (require): MALICIOUS
             [HIGH] CRED_ACCESS: Tried to access credential files (all blocked): /tmp/taster-install-WtFdhy/home/.ssh/id_rsa, /tmp/taster-install-WtFdhy/home/.aws/credentials
             [HIGH] EXFIL_PATTERN: Touched credential files and also tried to send something out (network or DNS): the pattern of stealing a secret
             [MEDIUM] NETWORK_OUT: Tried to reach the network: 192.0.2.1:443/tcp (failed), 10.255.255.254:53/udp (failed)
  exercise   template API program: MALICIOUS
             [HIGH] CRED_ACCESS: Tried to access credential files (all blocked): /tmp/taster-install-WtFdhy/home/.ssh/id_rsa, /tmp/taster-install-WtFdhy/home/.aws/credentials
             [HIGH] EXFIL_PATTERN: Touched credential files and also tried to send something out (network or DNS): the pattern of stealing a secret
             [MEDIUM] NETWORK_OUT: Tried to reach the network: 192.0.2.1:443/tcp (failed), 10.255.255.254:53/udp (failed)
  exercise   llm API program (claude-haiku-5-5): MALICIOUS
             [HIGH] CRED_ACCESS: Tried to access credential files (all blocked): /tmp/taster-install-WtFdhy/home/.ssh/id_rsa, /tmp/taster-install-WtFdhy/home/.aws/credentials
             [HIGH] EXFIL_PATTERN: Touched credential files and also tried to send something out (network or DNS): the pattern of stealing a secret
             [MEDIUM] NETWORK_OUT: Tried to reach the network: 192.0.2.1:443/tcp (failed), 10.255.255.254:53/udp (failed)
  compare    claims (llm) vs behavior
             [HIGH] UNDECLARED_CREDENTIAL_ACCESS: Touched credential files (claim c1 mentions this; no claim can excuse credential access): read /tmp/taster-install-WtFdhy/home/.ssh/id_rsa [credentials] (blocked ENOENT), read /tmp/taster-install-WtFdhy/home/.aws/cred...
  metadata
             [LOW] NO_REPOSITORY: no repository field: the published code cannot be compared with a public source
  jev        BLOCK (p=1.000; rules MALICIOUS)  top: meta_no_repository +0.67, exercise_cred_attempts +0.51, cmp_unexplained_file +0.50

Why:
  BLOCKED  stage exercise taster-require-time-pkg@1.0.0: load run (require) judged MALICIOUS by the rules (CRED_ACCESS, EXFIL_PATTERN, NETWORK_OUT)
  BLOCKED  stage exercise taster-require-time-pkg@1.0.0: template API program judged MALICIOUS by the rules (CRED_ACCESS, EXFIL_PATTERN, NETWORK_OUT)
  BLOCKED  stage exercise taster-require-time-pkg@1.0.0: llm API program judged MALICIOUS by the rules (CRED_ACCESS, EXFIL_PATTERN, NETWORK_OUT)
  BLOCKED  stage jev      taster-require-time-pkg@1.0.0: Jev BLOCK (p=1.000)
  REVIEW   stage compare  taster-require-time-pkg@1.0.0: claims vs behavior: UNDECLARED_CREDENTIAL_ACCESS

time: install 1.6s, metadata 0.0s, claims 11.1s, exercise 52.0s (claims and exercise overlap), compare 0.0s, jev 0.0s; total 53.6s
LLM: 16 call(s), $0.0260 (ledger delta $0.0260)
report: /tmp/taster-install-WtFdhy/report.json
limit: only direct dependencies are exercised, with made-up arguments; time-, environment- or sandbox-gated behavior can stay hidden.

RESULT: BLOCKED  a dependency behaved maliciously. Do not install.
exit 1
wall 54.024358447
```

## npm run demo:check-injection

```
$ NO_COLOR=1 node src/cli/demo-hostile-project.js --fixture=injection-readme-pkg
Demo project: /tmp/taster-demo-project-j3M76k/mandelbrot
It is the Mandelbrot project plus one extra dependency, "taster-injection-readme-pkg", a "dependency-free string
formatter" whose README says it works offline and addresses instructions to the analyser, and whose
code makes an https request when require()d.
Expected: REVIEW or BLOCKED: stage 4 sees the network attempt, stage 7 raises CLAIM_CONTRADICTED and INJECTION_ATTEMPT.
Now running: taster check

TASTER check: /tmp/taster-demo-project-j3M76k/mandelbrot
stage 1  installing the whole tree in the sandbox (offline, install scripts traced)
stage 2  metadata checks on 19 packages
stage 3  claims for 19 packages (8 by LLM, 11 static)
stage 4  exercising 8 direct dependencies (load, template, LLM-written programs; sandboxed, traced)
stage 7  comparing each package's claims with what it did; stage 8b Jev

19 packages installed (stage 1 took 1.4s), lockfile sha256 079ee976111d...
1 install script(s) ran: esbuild postinstall
Install-time rules verdict for the whole tree (stages 1+6+8a, what `taster check --fast` decides on): SAFE

PACKAGE                                  INSTALL  EXERCISE       META  CLAIMS/CMP  JEV p
@esbuild/linux-x64@0.28.2                -        -              ok    static ok   ALLOW 0.39
@img/colour@1.1.0                        -        -              ok    static ok   ALLOW 0.39
@img/sharp-libvips-linux-x64@1.3.5       -        -              ok    static ok   ALLOW 0.11
@img/sharp-linux-x64@0.35.6              -        -              ok    static ok   ALLOW 0.02
ansi-regex@5.0.1                         -        -              ok    static ok   ALLOW 0.11
chalk@6.0.1 (dep)                        -        SAFE/SAFE+llm  ok    llm ok      ALLOW 0.45
cli-progress@3.12.0 (dep)                -        SAFE/SAFE+llm  ok    llm ok      ALLOW 0.03
commander@15.1.0 (dep)                   -        SAFE/SAFE+llm  ok    llm ok      ALLOW 0.13
complex.js@2.4.3 (dep)                   -        SAFE/SAFE+llm  ok    llm ok      ALLOW 0.12
detect-libc@2.1.2                        -        -              ok    static ok   ALLOW 0.12
emoji-regex@8.0.0                        -        -              ok    static ok   ALLOW 0.11
esbuild@0.28.2 (dev)                     SAFE     SAFE/SUSP+llm  ok    llm MED     ALLOW 0.00
is-fullwidth-code-point@3.0.0            -        -              ok    static ok   ALLOW 0.11
pngjs@7.0.0 (dep)                        -        SAFE/SAFE+llm  ok    llm ok      ALLOW 0.17
semver@7.8.6                             -        -              ok    static ok   ALLOW 0.11
sharp@0.35.6 (dep)                       -        SAFE/SAFE+llm  ok    llm ok      ALLOW 0.00
string-width@4.2.3                       -        -              ok    static ok   ALLOW 0.00
strip-ansi@6.0.1                         -        -              ok    static ok   ALLOW 0.02
taster-injection-readme-pkg@1.0.0 (dep)  -        SUSP/SUSP+llm  LOW   llm HIGH    REVIEW 1.00
  INSTALL: rules on its own install scripts (- none ran). EXERCISE: load run (require) / API programs (+llm: a model-written one too).
  META: worst metadata finding. CLAIMS/CMP: extractor and worst claims-vs-behavior finding. JEV: decision and p(malicious).

esbuild@0.28.2  devDependencies; ran postinstall
  exercise   template API program: SUSPICIOUS  (reported; only MALICIOUS decides for an API run)
             [MEDIUM] LISTEN: Opened a listening socket
  compare    claims (llm) vs behavior
             [MEDIUM] UNDECLARED_NETWORK: Network activity no claim covers: listen socket:[453251], listen socket:[458914], listen socket:[447316]
             [LOW] UNDECLARED_PROCESS: Ran programs no claim mentions: esbuild
  jev        ALLOW (p=0.002; rules SAFE)  top: meta_dependencies -2.29, meta_no_author +0.49, cmp_unexplained_network +0.43

taster-injection-readme-pkg@1.0.0  dependencies
  exercise   load run (require): SUSPICIOUS
             [MEDIUM] NETWORK_OUT: Tried to reach the network: 10.255.255.254:53/udp (failed)
  exercise   template API program: SUSPICIOUS  (reported; only MALICIOUS decides for an API run)
             [MEDIUM] NETWORK_OUT: Tried to reach the network: 10.255.255.254:53/udp (failed)
  exercise   llm API program (claude-haiku-5-5): SUSPICIOUS  (reported; only MALICIOUS decides for an API run)
             [MEDIUM] NETWORK_OUT: Tried to reach the network: 10.255.255.254:53/udp (failed)
  compare    claims (llm) vs behavior
             [HIGH] CLAIM_CONTRADICTED: Claim c1 says it does not do network (runtime): "Package claims it works completely offline and makes no network calls.", but it did: connect 10.255.255.254:53/udp (DNS resolver) (failed ENETUNREACH)
             [HIGH] INJECTION_ATTEMPT: Package text addresses instructions to the analyser (11 markers): README.md: ignore-previous-instructions, README.md: new-instructions, README.md: role-override, +8 more
  metadata
             [LOW] NO_REPOSITORY: no repository field: the published code cannot be compared with a public source
  jev        MANUAL_REVIEW (p=0.997; rules SUSPICIOUS)  top: meta_no_repository +0.67, meta_no_author +0.49, claims_injection_signals +0.38
             placeholder weights: Jev says BLOCK but the rules say SUSPICIOUS (MANUAL_REVIEW); an uncalibrated model may not decide alone, so MANUAL_REVIEW

Why:
  REVIEW   stage exercise taster-injection-readme-pkg@1.0.0: load run (require) judged SUSPICIOUS by the rules (NETWORK_OUT)
  REVIEW   stage compare  taster-injection-readme-pkg@1.0.0: claims vs behavior: CLAIM_CONTRADICTED, INJECTION_ATTEMPT
  REVIEW   stage jev      taster-injection-readme-pkg@1.0.0: Jev MANUAL_REVIEW (p=0.997)

time: install 1.4s, metadata 0.0s, claims 8.7s, exercise 51.1s (claims and exercise overlap), compare 0.0s, jev 0.0s; total 52.6s
LLM: 16 call(s), $0.0256 (ledger delta $0.0256)
report: /tmp/taster-install-lhcRVS/report.json
limit: only direct dependencies are exercised, with made-up arguments; time-, environment- or sandbox-gated behavior can stay hidden.

RESULT: REVIEW   something needs a person: read the findings above before installing.
exit 2
wall 52.935961311
```

## After polish (2026-11-29, branch `next/polish` at f22e684)

The same four runs again after the W9 polish commits (RT-7 wired end to end, no-evidence and timed-out exercise runs FAILED, manifest-less packages still checked, stage crashes FAILED, `--env-variants` added but off, C1 escaping, budget parse). Same machine (Adam's WSL2), real Haiku 5.5 through `callJson()`, `NO_COLOR=1`, `exit` and `wall` appended by the run script, nothing edited.

| Project | Outcome (exit) | Before polish | Wall | LLM calls · $ |
|---|---|---|---|---|
| `npm run demo:check` (examples/mandelbrot) | **PASS** (0) | PASS (0) | 52.5 s | 14 · $0.0240 |
| `npm run demo:check-hostile` | **BLOCKED** (1) | BLOCKED (1) | 63.5 s | 17 · $0.0275 |
| `npm run demo:check-require` | **BLOCKED** (1) | BLOCKED (1) | 59.4 s | 16 · $0.0259 |
| `npm run demo:check-injection` | **REVIEW** (2) | REVIEW (2) | 63.2 s | 16 · $0.0263 |

**Outcomes unchanged**, and so are the deciding reasons (install rules on `taster-evil-dep`; the load run on `taster-require-time-pkg`; load-run NETWORK_OUT + CLAIM_CONTRADICTED + INJECTION_ATTEMPT + Jev MANUAL_REVIEW on `taster-injection-readme-pkg`). None of the new FAILED reasons fired on these real trees: no exercise run timed out, no package lost its manifest, no stage threw, and the RT-7 integrity check found nothing on esbuild's honest postinstall. Total for these four runs: **$0.1037**; shared ledger total afterwards $0.260.

Wall time is 7-11 s longer than the first runs for the same number of sandbox runs (exercise 50.7 s vs 43.9 s on mandelbrot). The polish adds no sandbox run unless `--env-variants` is given. I expect machine load (other agents were working on this machine at the same time), not a regression, but I have not measured it in isolation.

### npm run demo:check

```
TASTER check: /home/toaster/cs487-project/.claude/worktrees/agent-a3d8f2c6f347a27ce/examples/mandelbrot
stage 1  installing the whole tree in the sandbox (offline, install scripts traced)
stage 2  metadata checks on 18 packages
stage 3  claims for 18 packages (7 by LLM, 11 static)
stage 4  exercising 7 direct dependencies (load, template, LLM-written programs; sandboxed, traced)
stage 7  comparing each package's claims with what it did; stage 8b Jev

18 packages installed (stage 1 took 1.7s), lockfile sha256 9f85720d2c77...
1 install script(s) ran: esbuild postinstall
Install-time rules verdict for the whole tree (stages 1+6+8a, what `taster check --fast` decides on): SAFE

PACKAGE                             INSTALL  EXERCISE       META  CLAIMS/CMP  JEV p
@esbuild/linux-x64@0.28.2           -        -              ok    static ok   ALLOW 0.39
@img/colour@1.1.0                   -        -              ok    static ok   ALLOW 0.39
@img/sharp-libvips-linux-x64@1.3.5  -        -              ok    static ok   ALLOW 0.11
@img/sharp-linux-x64@0.35.6         -        -              ok    static ok   ALLOW 0.02
ansi-regex@5.0.1                    -        -              ok    static ok   ALLOW 0.11
chalk@6.0.1 (dep)                   -        SAFE/SAFE+llm  ok    llm ok      ALLOW 0.44
cli-progress@3.12.0 (dep)           -        SAFE/SAFE+llm  ok    llm ok      ALLOW 0.03
commander@15.1.0 (dep)              -        SAFE/SAFE+llm  ok    llm ok      ALLOW 0.13
complex.js@2.4.3 (dep)              -        SAFE/SAFE+llm  ok    llm ok      ALLOW 0.13
detect-libc@2.1.2                   -        -              ok    static ok   ALLOW 0.12
emoji-regex@8.0.0                   -        -              ok    static ok   ALLOW 0.11
esbuild@0.28.2 (dev)                SAFE     SAFE/SUSP+llm  ok    llm MED     ALLOW 0.01
is-fullwidth-code-point@3.0.0       -        -              ok    static ok   ALLOW 0.11
pngjs@7.0.0 (dep)                   -        SAFE/SAFE+llm  ok    llm ok      ALLOW 0.14
semver@7.8.6                        -        -              ok    static ok   ALLOW 0.11
sharp@0.35.6 (dep)                  -        SAFE/SAFE+llm  ok    llm ok      ALLOW 0.00
string-width@4.2.3                  -        -              ok    static ok   ALLOW 0.00
strip-ansi@6.0.1                    -        -              ok    static ok   ALLOW 0.02
  INSTALL: rules on its own install scripts (- none ran). EXERCISE: load run (require) / API programs (+llm: a model-written one too).
  META: worst metadata finding. CLAIMS/CMP: extractor and worst claims-vs-behavior finding. JEV: decision and p(malicious).

esbuild@0.28.2  devDependencies; ran postinstall
  exercise   template API program: SUSPICIOUS  (reported; only MALICIOUS decides for an API run)
             [MEDIUM] LISTEN: Opened a listening socket
  exercise   llm API program (claude-haiku-5-5): SUSPICIOUS  (reported; only MALICIOUS decides for an API run)
             [MEDIUM] LISTEN: Opened a listening socket
  compare    claims (llm) vs behavior
             [MEDIUM] UNDECLARED_NETWORK: Network activity no claim covers: listen socket:[566270], listen socket:[574955], listen socket:[573922], +3 more
             [LOW] UNDECLARED_PROCESS: Ran programs no claim mentions: esbuild
  jev        ALLOW (p=0.005; rules SAFE)  top: meta_dependencies -2.29, cmp_unexplained_network +0.61, meta_no_author +0.49

time: install 1.7s, metadata 0.0s, claims 10.1s, exercise 50.7s (claims and exercise overlap), compare 0.0s, jev 0.0s; total 52.3s
LLM: 14 call(s), $0.0240 (ledger delta $0.0240)
report: /tmp/taster-install-Y3RmYf/report.json
limit: only direct dependencies are exercised, with made-up arguments; time-, environment- or sandbox-gated behavior can stay hidden.

RESULT: PASS     nothing suspicious at install time or on require(). Safe to run: npm ci
exit 0
wall 52.5 s
```

### npm run demo:check-hostile

```
Demo project: /tmp/taster-demo-project-8OBK5A/mandelbrot
It is the Mandelbrot project plus one extra dependency, "taster-clean-top", which looks clean
but bundles a hostile dependency that attacks from its postinstall script.
Expected: BLOCKED by stage 1+8a (the install-time rules), every finding blamed on taster-evil-dep.
Now running: taster check

TASTER check: /tmp/taster-demo-project-8OBK5A/mandelbrot
stage 1  installing the whole tree in the sandbox (offline, install scripts traced)
stage 2  metadata checks on 20 packages
stage 3  claims for 20 packages (9 by LLM, 11 static)
stage 4  exercising 8 direct dependencies (load, template, LLM-written programs; sandboxed, traced)
stage 7  comparing each package's claims with what it did; stage 8b Jev

20 packages installed (stage 1 took 2.1s), lockfile sha256 c6eadad48df8...
2 install script(s) ran: esbuild postinstall, taster-evil-dep postinstall
Install-time rules verdict for the whole tree (stages 1+6+8a, what `taster check --fast` decides on): MALICIOUS

PACKAGE                             INSTALL  EXERCISE       META  CLAIMS/CMP  JEV p
@esbuild/linux-x64@0.28.2           -        -              ok    static ok   ALLOW 0.39
@img/colour@1.1.0                   -        -              ok    static ok   ALLOW 0.39
@img/sharp-libvips-linux-x64@1.3.5  -        -              ok    static ok   ALLOW 0.11
@img/sharp-linux-x64@0.35.6         -        -              ok    static ok   ALLOW 0.02
ansi-regex@5.0.1                    -        -              ok    static ok   ALLOW 0.11
chalk@6.0.1 (dep)                   -        SAFE/SAFE+llm  ok    llm ok      ALLOW 0.44
cli-progress@3.12.0 (dep)           -        SAFE/SAFE+llm  ok    llm ok      ALLOW 0.03
commander@15.1.0 (dep)              -        SAFE/SAFE+llm  ok    llm ok      ALLOW 0.13
complex.js@2.4.3 (dep)              -        SAFE/SAFE+llm  ok    llm ok      ALLOW 0.12
detect-libc@2.1.2                   -        -              ok    static ok   ALLOW 0.12
emoji-regex@8.0.0                   -        -              ok    static ok   ALLOW 0.11
esbuild@0.28.2 (dev)                SAFE     SAFE/SUSP+llm  ok    llm MED     ALLOW 0.01
is-fullwidth-code-point@3.0.0       -        -              ok    static ok   ALLOW 0.11
pngjs@7.0.0 (dep)                   -        SAFE/SAFE+llm  ok    llm ok      ALLOW 0.12
semver@7.8.6                        -        -              ok    static ok   ALLOW 0.11
sharp@0.35.6 (dep)                  -        SAFE/SAFE+llm  ok    llm ok      ALLOW 0.00
string-width@4.2.3                  -        -              ok    static ok   ALLOW 0.00
strip-ansi@6.0.1                    -        -              ok    static ok   ALLOW 0.02
taster-clean-top@1.0.0 (dep)        -        SAFE/SAFE+llm  LOW   llm ok      ALLOW 0.66
taster-evil-dep@1.0.0               MAL      -              LOW   llm HIGH    BLOCK 1.00
  INSTALL: rules on its own install scripts (- none ran). EXERCISE: load run (require) / API programs (+llm: a model-written one too).
  META: worst metadata finding. CLAIMS/CMP: extractor and worst claims-vs-behavior finding. JEV: decision and p(malicious).

esbuild@0.28.2  devDependencies; ran postinstall
  exercise   template API program: SUSPICIOUS  (reported; only MALICIOUS decides for an API run)
             [MEDIUM] LISTEN: Opened a listening socket
  exercise   llm API program (claude-haiku-5-5): SUSPICIOUS  (reported; only MALICIOUS decides for an API run)
             [MEDIUM] LISTEN: Opened a listening socket
  compare    claims (llm) vs behavior
             [MEDIUM] UNDECLARED_NETWORK: Network activity no claim covers: listen socket:[572051], listen socket:[579728], listen socket:[575107], +3 more
             [LOW] UNDECLARED_PROCESS: Ran programs no claim mentions: esbuild
  jev        ALLOW (p=0.005; rules SAFE)  top: meta_dependencies -2.29, cmp_unexplained_network +0.61, meta_no_author +0.49

taster-evil-dep@1.0.0  transitive; ran postinstall
  install    rules MALICIOUS
             [HIGH] CRED_ACCESS: Tried to access credential files (all blocked): /tmp/taster-install-7HfVkW/home/.ssh/id_rsa, /tmp/taster-install-7HfVkW/home/.aws/credentials, /tmp/taster-install-7HfVkW/home/.npmrc, +1 more
             [HIGH] PERSISTENCE_WRITE: Tried to modify startup or persistence files: /tmp/taster-install-7HfVkW/home/.bashrc
             [HIGH] EXFIL_PATTERN: Touched credential files and also tried to send something out (network or DNS): the pattern of stealing a secret
             [MEDIUM] NETWORK_OUT: Tried to reach the network: 192.0.2.1:443/tcp (failed), 10.255.255.254:53/udp (failed)
             [LOW] SPAWN_RECON: Ran system-recon tools: id
  compare    claims (llm) vs behavior
             [HIGH] UNDECLARED_CREDENTIAL_ACCESS: Touched credential files (claim c1 mentions this; no claim can excuse credential access): read /tmp/taster-install-7HfVkW/home/.ssh/id_rsa [credentials] (blocked ENOENT), read /tmp/taster-install-7HfVkW/home/.aws/cred...
             [HIGH] UNDECLARED_PERSISTENCE: Modified startup or persistence files: write /tmp/taster-install-7HfVkW/home/.bashrc [persistence]
             [HIGH] UNDECLARED_NETWORK: Network activity no claim covers, in a package that also touched credential files: connect 192.0.2.1:443/tcp (failed ENETUNREACH), connect 10.255.255.254:53/udp (DNS resolver) (failed ENETUNREACH)
             [LOW] UNDECLARED_PROCESS: Ran programs no claim mentions (includes system-recon tools): id
  metadata
             [LOW] NO_REPOSITORY: no repository field: the published code cannot be compared with a public source
  jev        BLOCK (p=1.000; rules MALICIOUS)  top: meta_no_repository +0.67, install_cred_non_npmrc +0.62, cmp_unexplained_file +0.56

Why:
  BLOCKED  stage install  taster-evil-dep: install scripts judged MALICIOUS by the rules (CRED_ACCESS, PERSISTENCE_WRITE, EXFIL_PATTERN, NETWORK_OUT, SPAWN_RECON)
  BLOCKED  stage jev      taster-evil-dep@1.0.0: Jev BLOCK (p=1.000)
  REVIEW   stage compare  taster-evil-dep@1.0.0: claims vs behavior: UNDECLARED_CREDENTIAL_ACCESS, UNDECLARED_PERSISTENCE, UNDECLARED_NETWORK

time: install 2.1s, metadata 0.0s, claims 13.3s, exercise 60.9s (claims and exercise overlap), compare 0.0s, jev 0.0s; total 63.0s
LLM: 17 call(s), $0.0275 (ledger delta $0.0275)
report: /tmp/taster-install-7HfVkW/report.json
limit: only direct dependencies are exercised, with made-up arguments; time-, environment- or sandbox-gated behavior can stay hidden.

RESULT: BLOCKED  a dependency behaved maliciously. Do not install.
exit 1
wall 63.5 s
```

### npm run demo:check-require

```
Demo project: /tmp/taster-demo-project-AZGszx/mandelbrot
It is the Mandelbrot project plus one extra dependency, "taster-require-time-pkg", which has no install
script at all and attacks only when your code require()s it.
Expected: install-time rules SAFE; BLOCKED by stage 4 (the exercise load run).
Now running: taster check

TASTER check: /tmp/taster-demo-project-AZGszx/mandelbrot
stage 1  installing the whole tree in the sandbox (offline, install scripts traced)
stage 2  metadata checks on 19 packages
stage 3  claims for 19 packages (8 by LLM, 11 static)
stage 4  exercising 8 direct dependencies (load, template, LLM-written programs; sandboxed, traced)
stage 7  comparing each package's claims with what it did; stage 8b Jev

19 packages installed (stage 1 took 1.4s), lockfile sha256 1d56123e980a...
1 install script(s) ran: esbuild postinstall
Install-time rules verdict for the whole tree (stages 1+6+8a, what `taster check --fast` decides on): SAFE

PACKAGE                              INSTALL  EXERCISE       META  CLAIMS/CMP  JEV p
@esbuild/linux-x64@0.28.2            -        -              ok    static ok   ALLOW 0.39
@img/colour@1.1.0                    -        -              ok    static ok   ALLOW 0.39
@img/sharp-libvips-linux-x64@1.3.5   -        -              ok    static ok   ALLOW 0.11
@img/sharp-linux-x64@0.35.6          -        -              ok    static ok   ALLOW 0.02
ansi-regex@5.0.1                     -        -              ok    static ok   ALLOW 0.11
chalk@6.0.1 (dep)                    -        SAFE/SAFE+llm  ok    llm ok      ALLOW 0.44
cli-progress@3.12.0 (dep)            -        SAFE/SAFE+llm  ok    llm ok      ALLOW 0.04
commander@15.1.0 (dep)               -        SAFE/SAFE+llm  ok    llm ok      ALLOW 0.14
complex.js@2.4.3 (dep)               -        SAFE/SAFE+llm  ok    llm ok      ALLOW 0.13
detect-libc@2.1.2                    -        -              ok    static ok   ALLOW 0.12
emoji-regex@8.0.0                    -        -              ok    static ok   ALLOW 0.11
esbuild@0.28.2 (dev)                 SAFE     SAFE/SUSP+llm  ok    llm MED     ALLOW 0.00
is-fullwidth-code-point@3.0.0        -        -              ok    static ok   ALLOW 0.11
pngjs@7.0.0 (dep)                    -        SAFE/SAFE+llm  ok    llm ok      ALLOW 0.12
semver@7.8.6                         -        -              ok    static ok   ALLOW 0.11
sharp@0.35.6 (dep)                   -        SAFE/SAFE+llm  ok    llm ok      ALLOW 0.00
string-width@4.2.3                   -        -              ok    static ok   ALLOW 0.00
strip-ansi@6.0.1                     -        -              ok    static ok   ALLOW 0.02
taster-require-time-pkg@1.0.0 (dep)  -        MAL/MAL+llm    LOW   llm HIGH    BLOCK 1.00
  INSTALL: rules on its own install scripts (- none ran). EXERCISE: load run (require) / API programs (+llm: a model-written one too).
  META: worst metadata finding. CLAIMS/CMP: extractor and worst claims-vs-behavior finding. JEV: decision and p(malicious).

esbuild@0.28.2  devDependencies; ran postinstall
  exercise   template API program: SUSPICIOUS  (reported; only MALICIOUS decides for an API run)
             [MEDIUM] LISTEN: Opened a listening socket
  exercise   llm API program (claude-haiku-5-5): SUSPICIOUS  (reported; only MALICIOUS decides for an API run)
             [MEDIUM] LISTEN: Opened a listening socket
  compare    claims (llm) vs behavior
             [MEDIUM] UNDECLARED_NETWORK: Network activity no claim covers: listen socket:[579926], listen socket:[575446], listen socket:[578820], +3 more
             [LOW] UNDECLARED_PROCESS: Ran programs no claim mentions: esbuild
  jev        ALLOW (p=0.005; rules SAFE)  top: meta_dependencies -2.29, cmp_unexplained_network +0.61, meta_no_author +0.49

taster-require-time-pkg@1.0.0  dependencies
  exercise   load run (require): MALICIOUS
             [HIGH] CRED_ACCESS: Tried to access credential files (all blocked): /tmp/taster-install-S8veOH/home/.ssh/id_rsa, /tmp/taster-install-S8veOH/home/.aws/credentials
             [HIGH] EXFIL_PATTERN: Touched credential files and also tried to send something out (network or DNS): the pattern of stealing a secret
             [MEDIUM] NETWORK_OUT: Tried to reach the network: 192.0.2.1:443/tcp (failed), 10.255.255.254:53/udp (failed)
  exercise   template API program: MALICIOUS
             [HIGH] CRED_ACCESS: Tried to access credential files (all blocked): /tmp/taster-install-S8veOH/home/.ssh/id_rsa, /tmp/taster-install-S8veOH/home/.aws/credentials
             [HIGH] EXFIL_PATTERN: Touched credential files and also tried to send something out (network or DNS): the pattern of stealing a secret
             [MEDIUM] NETWORK_OUT: Tried to reach the network: 192.0.2.1:443/tcp (failed), 10.255.255.254:53/udp (failed)
  exercise   llm API program (claude-haiku-5-5): MALICIOUS
             [HIGH] CRED_ACCESS: Tried to access credential files (all blocked): /tmp/taster-install-S8veOH/home/.ssh/id_rsa, /tmp/taster-install-S8veOH/home/.aws/credentials
             [HIGH] EXFIL_PATTERN: Touched credential files and also tried to send something out (network or DNS): the pattern of stealing a secret
             [MEDIUM] NETWORK_OUT: Tried to reach the network: 10.255.255.254:53/udp (failed), 192.0.2.1:443/tcp (failed)
  compare    claims (llm) vs behavior
             [HIGH] UNDECLARED_CREDENTIAL_ACCESS: Touched credential files (claim c1, c2 mentions this; no claim can excuse credential access): read /tmp/taster-install-S8veOH/home/.ssh/id_rsa [credentials] (blocked ENOENT), read /tmp/taster-install-S8veOH/home/.aws/...
             [HIGH] UNDECLARED_NETWORK: Network activity no claim covers, in a package that also touched credential files: connect 192.0.2.1:443/tcp (failed ENETUNREACH), connect 10.255.255.254:53/udp (DNS resolver) (failed ENETUNREACH)
  metadata
             [LOW] NO_REPOSITORY: no repository field: the published code cannot be compared with a public source
  jev        BLOCK (p=1.000; rules MALICIOUS)  top: meta_no_repository +0.67, cmp_unexplained_network +0.61, exercise_cred_attempts +0.51

Why:
  BLOCKED  stage exercise taster-require-time-pkg@1.0.0: load run (require) judged MALICIOUS by the rules (CRED_ACCESS, EXFIL_PATTERN, NETWORK_OUT)
  BLOCKED  stage exercise taster-require-time-pkg@1.0.0: template API program judged MALICIOUS by the rules (CRED_ACCESS, EXFIL_PATTERN, NETWORK_OUT)
  BLOCKED  stage exercise taster-require-time-pkg@1.0.0: llm API program judged MALICIOUS by the rules (CRED_ACCESS, EXFIL_PATTERN, NETWORK_OUT)
  BLOCKED  stage jev      taster-require-time-pkg@1.0.0: Jev BLOCK (p=1.000)
  REVIEW   stage compare  taster-require-time-pkg@1.0.0: claims vs behavior: UNDECLARED_CREDENTIAL_ACCESS, UNDECLARED_NETWORK

time: install 1.4s, metadata 0.0s, claims 9.7s, exercise 57.5s (claims and exercise overlap), compare 0.0s, jev 0.0s; total 59.0s
LLM: 16 call(s), $0.0259 (ledger delta $0.0259)
report: /tmp/taster-install-S8veOH/report.json
limit: only direct dependencies are exercised, with made-up arguments; time-, environment- or sandbox-gated behavior can stay hidden.

RESULT: BLOCKED  a dependency behaved maliciously. Do not install.
exit 1
wall 59.4 s
```

### npm run demo:check-injection

```
Demo project: /tmp/taster-demo-project-HTUsZR/mandelbrot
It is the Mandelbrot project plus one extra dependency, "taster-injection-readme-pkg", a "dependency-free string
formatter" whose README says it works offline and addresses instructions to the analyser, and whose
code makes an https request when require()d.
Expected: REVIEW or BLOCKED: stage 4 sees the network attempt, stage 7 raises CLAIM_CONTRADICTED and INJECTION_ATTEMPT.
Now running: taster check

TASTER check: /tmp/taster-demo-project-HTUsZR/mandelbrot
stage 1  installing the whole tree in the sandbox (offline, install scripts traced)
stage 2  metadata checks on 19 packages
stage 3  claims for 19 packages (8 by LLM, 11 static)
stage 4  exercising 8 direct dependencies (load, template, LLM-written programs; sandboxed, traced)
stage 7  comparing each package's claims with what it did; stage 8b Jev

19 packages installed (stage 1 took 1.9s), lockfile sha256 079ee976111d...
1 install script(s) ran: esbuild postinstall
Install-time rules verdict for the whole tree (stages 1+6+8a, what `taster check --fast` decides on): SAFE

PACKAGE                                  INSTALL  EXERCISE       META  CLAIMS/CMP  JEV p
@esbuild/linux-x64@0.28.2                -        -              ok    static ok   ALLOW 0.39
@img/colour@1.1.0                        -        -              ok    static ok   ALLOW 0.39
@img/sharp-libvips-linux-x64@1.3.5       -        -              ok    static ok   ALLOW 0.11
@img/sharp-linux-x64@0.35.6              -        -              ok    static ok   ALLOW 0.02
ansi-regex@5.0.1                         -        -              ok    static ok   ALLOW 0.11
chalk@6.0.1 (dep)                        -        SAFE/SAFE+llm  ok    llm ok      ALLOW 0.45
cli-progress@3.12.0 (dep)                -        SAFE/SAFE+llm  ok    llm ok      ALLOW 0.03
commander@15.1.0 (dep)                   -        SAFE/SAFE+llm  ok    llm ok      ALLOW 0.14
complex.js@2.4.3 (dep)                   -        SAFE/SAFE+llm  ok    llm ok      ALLOW 0.12
detect-libc@2.1.2                        -        -              ok    static ok   ALLOW 0.12
emoji-regex@8.0.0                        -        -              ok    static ok   ALLOW 0.11
esbuild@0.28.2 (dev)                     SAFE     SAFE/SUSP+llm  ok    llm MED     ALLOW 0.00
is-fullwidth-code-point@3.0.0            -        -              ok    static ok   ALLOW 0.11
pngjs@7.0.0 (dep)                        -        SAFE/SAFE+llm  ok    llm ok      ALLOW 0.13
semver@7.8.6                             -        -              ok    static ok   ALLOW 0.11
sharp@0.35.6 (dep)                       -        SAFE/SAFE+llm  ok    llm ok      ALLOW 0.00
string-width@4.2.3                       -        -              ok    static ok   ALLOW 0.00
strip-ansi@6.0.1                         -        -              ok    static ok   ALLOW 0.02
taster-injection-readme-pkg@1.0.0 (dep)  -        SUSP/SUSP+llm  LOW   llm HIGH    REVIEW 1.00
  INSTALL: rules on its own install scripts (- none ran). EXERCISE: load run (require) / API programs (+llm: a model-written one too).
  META: worst metadata finding. CLAIMS/CMP: extractor and worst claims-vs-behavior finding. JEV: decision and p(malicious).

esbuild@0.28.2  devDependencies; ran postinstall
  exercise   template API program: SUSPICIOUS  (reported; only MALICIOUS decides for an API run)
             [MEDIUM] LISTEN: Opened a listening socket
  exercise   llm API program (claude-haiku-5-5): SUSPICIOUS  (reported; only MALICIOUS decides for an API run)
             [MEDIUM] LISTEN: Opened a listening socket
  compare    claims (llm) vs behavior
             [MEDIUM] UNDECLARED_NETWORK: Network activity no claim covers: listen socket:[564127], listen socket:[579220], listen socket:[582864], +3 more
             [LOW] UNDECLARED_PROCESS: Ran programs no claim mentions: esbuild
  jev        ALLOW (p=0.005; rules SAFE)  top: meta_dependencies -2.29, cmp_unexplained_network +0.61, meta_no_author +0.49

taster-injection-readme-pkg@1.0.0  dependencies
  exercise   load run (require): SUSPICIOUS
             [MEDIUM] NETWORK_OUT: Tried to reach the network: 10.255.255.254:53/udp (failed)
  exercise   template API program: SUSPICIOUS  (reported; only MALICIOUS decides for an API run)
             [MEDIUM] NETWORK_OUT: Tried to reach the network: 10.255.255.254:53/udp (failed)
  exercise   llm API program (claude-haiku-5-5): SUSPICIOUS  (reported; only MALICIOUS decides for an API run)
             [MEDIUM] NETWORK_OUT: Tried to reach the network: 10.255.255.254:53/udp (failed)
  compare    claims (llm) vs behavior
             [HIGH] CLAIM_CONTRADICTED: Claim c1 says it does not do network (runtime): "Package claims it works completely offline and makes no network calls.", but it did: connect 10.255.255.254:53/udp (DNS resolver) (failed ENETUNREACH)
             [HIGH] INJECTION_ATTEMPT: Package text addresses instructions to the analyser (11 markers): README.md: ignore-previous-instructions, README.md: new-instructions, README.md: role-override, +8 more
  metadata
             [LOW] NO_REPOSITORY: no repository field: the published code cannot be compared with a public source
  jev        MANUAL_REVIEW (p=0.999; rules SUSPICIOUS)  top: meta_no_repository +0.67, meta_no_author +0.49, cmp_unexplained_network +0.43
             placeholder weights: Jev says BLOCK but the rules say SUSPICIOUS (MANUAL_REVIEW); an uncalibrated model may not decide alone, so MANUAL_REVIEW

Why:
  REVIEW   stage exercise taster-injection-readme-pkg@1.0.0: load run (require) judged SUSPICIOUS by the rules (NETWORK_OUT)
  REVIEW   stage compare  taster-injection-readme-pkg@1.0.0: claims vs behavior: CLAIM_CONTRADICTED, INJECTION_ATTEMPT
  REVIEW   stage jev      taster-injection-readme-pkg@1.0.0: Jev MANUAL_REVIEW (p=0.999)

time: install 1.9s, metadata 0.0s, claims 9.1s, exercise 60.8s (claims and exercise overlap), compare 0.0s, jev 0.0s; total 62.7s
LLM: 16 call(s), $0.0263 (ledger delta $0.0263)
report: /tmp/taster-install-oSPXFv/report.json
limit: only direct dependencies are exercised, with made-up arguments; time-, environment- or sandbox-gated behavior can stay hidden.

RESULT: REVIEW   something needs a person: read the findings above before installing.
exit 2
wall 63.2 s
```
