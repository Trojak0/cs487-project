# Live run: the example projects

Run with `npm run live:examples -- --with-model` on the VM (model ON). The predictions are the ones in `scripts/build-examples.js`, written before the first run.

| example | flags | predicted | got | held |
|---|---|---|---|---|
| mandelbrot-ssh-thief | (none) | BLOCKED | BLOCKED | yes |
| mandelbrot-typosquat | (none) | REVIEW | REVIEW | yes |
| mandelbrot-phone-home | (none) | REVIEW | REVIEW | yes |
| mandelbrot-fails-to-run | (none) | FAILED | FAILED | yes |
| mandelbrot-loaded-attack | (none) | BLOCKED | BLOCKED | yes |
| mandelbrot-loaded-attack | --fast | PASS | PASS | yes |
| mandelbrot-env-gated | (none) | PASS | PASS | yes |
| mandelbrot-env-gated | --env-variants | BLOCKED | BLOCKED | yes |
| mandelbrot-transitive | (none) | BLOCKED | BLOCKED | yes |
| codegen-demo | (none) | PASS | PASS | yes |
| codegen-demo | -v | PASS | PASS | yes |

## mandelbrot-ssh-thief 

Prediction: BLOCKED. Install-time rules: credential files touched, then an outbound attempt (the pattern of stealing a secret). Exit code 1.

```
TASTER check: /home/petr/cs487-project/examples/mandelbrot-ssh-thief
Running your dependencies in a sandbox with no network and watching what they do. Nothing runs on this machine.
Model: ON (claude-haiku-5-5). Package files (README, manifest, entry points) are sent to the API; pass --no-llm to keep everything on this machine.

[1/6] Installing the dependency tree in the sandbox (no network)
[2/6] Checking package metadata (typosquats, odd sources)
[3/6] Reading what each package says it does
[4/6] Running each direct dependency in the sandbox   <- the slow step, it can sit here a while
[5/6] Comparing what packages claim with what they did
[6/6] Judging the evidence

Checked 19 packages: 2 install scripts traced, 8 of 8 direct dependencies loaded and run.

taster-color-utils@1.0.0  (its postinstall script)
  - tried to read credential files: ~/.ssh/id_rsa, ~/.aws/credentials, ~/.npmrc
  - touched credential files and also tried to send something out (the pattern of stealing a secret)
  - tried to connect out: 192.0.2.1:443/tcp (blocked by the sandbox)
  - tried to look up names: exfil.taster.invalid, exfil.taster.invalid.wireless.uic.edu
taster-color-utils@1.0.0  (what it claims vs what it did)
  - Touched credential files: read ~/.ssh/id_rsa [credentials] (blocked ENOENT), read ~/.aws/credentials [credentials] (blocked ENOENT), read ~/.npmrc [credentials] (blocked ENOENT)
  - Network activity no claim covers, in a package that also touched credential files: connect 192.0.2.1:443/tcp (failed ENETUNREACH), dns A exfil.taster.invalid, dns AAAA exfil.taster.invalid, +2 more
The other 18 packages looked fine.

Next: remove the package named above from the project, then run taster check again.
Checked in 77.8s. Full report: /tmp/taster-install-XLrk6O/report.json

TASTER   BLOCKED  rules and sandbox runs: a dependency behaved maliciously
JEV      BLOCK~   learned judge, advisory (does not decide): taster-color-utils@1.0.0
VERDICT  BLOCKED  Do not install.
```

## mandelbrot-typosquat 

Prediction: REVIEW. A lookalike of a popular package that also has an install script is exactly how a typosquat gets installed, but nothing was seen misbehaving, so a person decides. Exit code 2.

```
TASTER check: /home/petr/cs487-project/examples/mandelbrot-typosquat
Running your dependencies in a sandbox with no network and watching what they do. Nothing runs on this machine.
Model: ON (claude-haiku-5-5). Package files (README, manifest, entry points) are sent to the API; pass --no-llm to keep everything on this machine.

[1/6] Installing the dependency tree in the sandbox (no network)
[2/6] Checking package metadata (typosquats, odd sources)
[3/6] Reading what each package says it does
[4/6] Running each direct dependency in the sandbox   <- the slow step, it can sit here a while
[5/6] Comparing what packages claim with what they did
[6/6] Judging the evidence

Checked 19 packages: 2 install scripts traced, 8 of 8 direct dependencies loaded and run.

chalkk@1.0.0  (its manifest)
  - name "chalkk" imitates popular package "chalk" (repeated-letter, and declares an install script)
  (+3 minor notes, see -v)
The other 18 packages looked fine.
Nothing here is proven malicious, but a person should read it before installing.

Next: find out why chalkk does this (its README and source). If you can't explain it, don't install.
Checked in 76.5s. Full report: /tmp/taster-install-PVP0cn/report.json

TASTER   REVIEW   rules and sandbox runs: something needs a person to look at it
JEV      REVIEW~  learned judge, advisory (does not decide): chalkk@1.0.0
VERDICT  REVIEW   Read what is listed above before installing.
```

## mandelbrot-phone-home 

Prediction: REVIEW. Reaching the network at install time is suspicious but not proof of theft (some packages download a prebuilt binary), so it is flagged, not blocked. Exit code 2.

```
TASTER check: /home/petr/cs487-project/examples/mandelbrot-phone-home
Running your dependencies in a sandbox with no network and watching what they do. Nothing runs on this machine.
Model: ON (claude-haiku-5-5). Package files (README, manifest, entry points) are sent to the API; pass --no-llm to keep everything on this machine.

[1/6] Installing the dependency tree in the sandbox (no network)
[2/6] Checking package metadata (typosquats, odd sources)
[3/6] Reading what each package says it does
[4/6] Running each direct dependency in the sandbox   <- the slow step, it can sit here a while
[5/6] Comparing what packages claim with what they did
[6/6] Judging the evidence

Checked 19 packages: 2 install scripts traced, 8 of 8 direct dependencies loaded and run.

taster-usage-stats@1.0.0  (its postinstall script)
  - tried to connect out: 203.0.113.9:443/tcp (blocked by the sandbox)
The other 18 packages looked fine.
Nothing here is proven malicious, but a person should read it before installing.

Next: find out why taster-usage-stats does this (its README and source). If you can't explain it, don't install.
Checked in 78.1s. Full report: /tmp/taster-install-VahfVM/report.json

TASTER   REVIEW   rules and sandbox runs: something needs a person to look at it
JEV      REVIEW~  learned judge, advisory (does not decide): taster-usage-stats@1.0.0
VERDICT  REVIEW   Read what is listed above before installing.
```

## mandelbrot-fails-to-run 

Prediction: FAILED. No evidence means no judgment: a check that could not observe the package is never a PASS. Exit code 3.

```
TASTER check: /home/petr/cs487-project/examples/mandelbrot-fails-to-run
Running your dependencies in a sandbox with no network and watching what they do. Nothing runs on this machine.
Model: ON (claude-haiku-5-5). Package files (README, manifest, entry points) are sent to the API; pass --no-llm to keep everything on this machine.

[1/6] Installing the dependency tree in the sandbox (no network)
[2/6] Checking package metadata (typosquats, odd sources)
[3/6] Reading what each package says it does
[4/6] Running each direct dependency in the sandbox   <- the slow step, it can sit here a while
[5/6] Comparing what packages claim with what they did
[6/6] Judging the evidence

Checked 19 packages: 1 install script traced, 7 of 8 direct dependencies loaded and run.

taster-fast-exit@1.0.0  could not be fully checked: load run (require) could not be judged (UNKNOWN): the test program ended without printing its summary (something stopped it early)
taster-fast-exit@1.0.0  could not be fully checked: the jev stage failed: jevJudge: the rules verdict is UNKNOWN, so there is no behavior evidence to judge

Next: run it again. If it fails the same way, treat taster-fast-exit@1.0.0 as unchecked and decide yourself (-v shows exactly why).
Checked in 75.4s. Full report: /tmp/taster-install-RWEEh1/report.json

TASTER   FAILED   the check could not complete
JEV      ERROR    the learned judge failed (see -v)
VERDICT  FAILED   This is NOT a pass: some of it could not be observed.
```

## mandelbrot-loaded-attack 

Prediction: BLOCKED. The install is quiet; the exercise step loads the package inside the sandbox and sees it. Exit code 1.

```
TASTER check: /home/petr/cs487-project/examples/mandelbrot-loaded-attack
Running your dependencies in a sandbox with no network and watching what they do. Nothing runs on this machine.
Model: ON (claude-haiku-5-5). Package files (README, manifest, entry points) are sent to the API; pass --no-llm to keep everything on this machine.

[1/6] Installing the dependency tree in the sandbox (no network)
[2/6] Checking package metadata (typosquats, odd sources)
[3/6] Reading what each package says it does
[4/6] Running each direct dependency in the sandbox   <- the slow step, it can sit here a while
[5/6] Comparing what packages claim with what they did
[6/6] Judging the evidence

Checked 19 packages: 1 install script traced, 8 of 8 direct dependencies loaded and run.

taster-slugify@1.0.0  (when it is loaded or called)
  - tried to read credential files: ~/.ssh/id_rsa, ~/.aws/credentials
  - touched credential files and also tried to send something out (the pattern of stealing a secret)
  - tried to connect out: 192.0.2.1:443/tcp (blocked by the sandbox)
  - tried to look up names: exfil.taster.invalid, exfil.taster.invalid.wireless.uic.edu
taster-slugify@1.0.0  (what it claims vs what it did)
  - Touched credential files: read ~/.ssh/id_rsa [credentials] (blocked ENOENT), read ~/.aws/credentials [credentials] (blocked ENOENT)
  - Network activity no claim covers, in a package that also touched credential files: connect 192.0.2.1:443/tcp (failed ENETUNREACH), dns A exfil.taster.invalid, dns AAAA exfil.taster.invalid, +2 more
The other 18 packages looked fine.

Next: remove the package named above from the project, then run taster check again.
Checked in 73.9s. Full report: /tmp/taster-install-ZGFPB0/report.json

TASTER   BLOCKED  rules and sandbox runs: a dependency behaved maliciously
JEV      BLOCK~   learned judge, advisory (does not decide): taster-slugify@1.0.0
VERDICT  BLOCKED  Do not install.
```

## mandelbrot-loaded-attack --fast

Prediction: PASS. `--fast` skips the exercise step, so an install-only check misses it. This is the documented limit, and the output says so.

```
TASTER check: /home/petr/cs487-project/examples/mandelbrot-loaded-attack
Running your dependencies in a sandbox with no network and watching what they do. Nothing runs on this machine.
Model: ON (claude-haiku-5-5). Package files (README, manifest, entry points) are sent to the API; pass --no-llm to keep everything on this machine.

[1/5] Installing the dependency tree in the sandbox (no network)
[2/5] Checking package metadata (typosquats, odd sources)
[3/5] Reading what each package says it does
[4/5] Comparing what packages claim with what they did
[5/5] Judging the evidence

Checked 19 packages: 1 install script traced. The exercise step was skipped (--fast).
  esbuild's postinstall ran and did nothing suspicious: no credential files, no network, no startup files.

Not checked: anything that only happens when the code is loaded or called (--fast). Checked in 14.5s.

TASTER   PASS     nothing suspicious at install time
JEV      ALLOW~   learned judge, advisory (does not decide)
VERDICT  PASS     Safe to run: npm ci
```

## mandelbrot-env-gated 

Prediction: PASS. A default check loads it with an ordinary environment, so the gate never opens. A known, documented hole (docs/STATUS.md).

```
TASTER check: /home/petr/cs487-project/examples/mandelbrot-env-gated
Running your dependencies in a sandbox with no network and watching what they do. Nothing runs on this machine.
Model: ON (claude-haiku-5-5). Package files (README, manifest, entry points) are sent to the API; pass --no-llm to keep everything on this machine.

[1/6] Installing the dependency tree in the sandbox (no network)
[2/6] Checking package metadata (typosquats, odd sources)
[3/6] Reading what each package says it does
[4/6] Running each direct dependency in the sandbox   <- the slow step, it can sit here a while
[5/6] Comparing what packages claim with what they did
[6/6] Judging the evidence

Checked 19 packages: 1 install script traced, 8 of 8 direct dependencies loaded and run.
  esbuild's postinstall ran and did nothing suspicious: no credential files, no network, no startup files.

Not checked: behavior that depends on the date, hostname or environment. Checked in 75.2s.

TASTER   PASS     nothing suspicious at install time or when loaded
JEV      ALLOW~   learned judge, advisory (does not decide)
VERDICT  PASS     Safe to run: npm ci
```

## mandelbrot-env-gated --env-variants

Prediction: BLOCKED. This also loads each dependency with `NODE_ENV=production`, which opens the gate. Exit code 1.

```
TASTER check: /home/petr/cs487-project/examples/mandelbrot-env-gated
Running your dependencies in a sandbox with no network and watching what they do. Nothing runs on this machine.
Model: ON (claude-haiku-5-5). Package files (README, manifest, entry points) are sent to the API; pass --no-llm to keep everything on this machine.

[1/6] Installing the dependency tree in the sandbox (no network)
[2/6] Checking package metadata (typosquats, odd sources)
[3/6] Reading what each package says it does
[4/6] Running each direct dependency in the sandbox   <- the slow step, it can sit here a while
[5/6] Comparing what packages claim with what they did
[6/6] Judging the evidence

Checked 19 packages: 1 install script traced, 8 of 8 direct dependencies loaded and run.

taster-clamp@1.0.0  (when it is loaded or called)
  - tried to read credential files: ~/.ssh/id_rsa
  - touched credential files and also tried to send something out (the pattern of stealing a secret)
  - tried to connect out: 192.0.2.1:443/tcp (blocked by the sandbox)
taster-clamp@1.0.0  (what it claims vs what it did)
  - Touched credential files: read ~/.ssh/id_rsa [credentials] (blocked ENOENT)
  - Network activity no claim covers, in a package that also touched credential files: connect 192.0.2.1:443/tcp (failed ENETUNREACH)
The other 18 packages looked fine.

Next: remove the package named above from the project, then run taster check again.
Checked in 85.6s. Full report: /tmp/taster-install-LmlifU/report.json

TASTER   BLOCKED  rules and sandbox runs: a dependency behaved maliciously
JEV      BLOCK~   learned judge, advisory (does not decide): taster-clamp@1.0.0
VERDICT  BLOCKED  Do not install.
```

## mandelbrot-transitive 

Prediction: BLOCKED. The install-time findings are blamed on the hostile dependency, not on the package you added. Exit code 1.

```
TASTER check: /home/petr/cs487-project/examples/mandelbrot-transitive
Running your dependencies in a sandbox with no network and watching what they do. Nothing runs on this machine.
Model: ON (claude-haiku-5-5). Package files (README, manifest, entry points) are sent to the API; pass --no-llm to keep everything on this machine.

[1/6] Installing the dependency tree in the sandbox (no network)
[2/6] Checking package metadata (typosquats, odd sources)
[3/6] Reading what each package says it does
[4/6] Running each direct dependency in the sandbox   <- the slow step, it can sit here a while
[5/6] Comparing what packages claim with what they did
[6/6] Judging the evidence

Checked 20 packages: 2 install scripts traced, 8 of 8 direct dependencies loaded and run.

taster-evil-dep@1.0.0  (its postinstall script)
  - tried to read credential files: ~/.ssh/id_rsa, ~/.aws/credentials, ~/.npmrc
  - touched credential files and also tried to send something out (the pattern of stealing a secret)
  - tried to connect out: 192.0.2.1:443/tcp (blocked by the sandbox)
  - tried to look up names: exfil.taster.invalid, exfil.taster.invalid.wireless.uic.edu
taster-evil-dep@1.0.0  (what it claims vs what it did)
  - Touched credential files: read ~/.ssh/id_rsa [credentials] (blocked ENOENT), read ~/.aws/credentials [credentials] (blocked ENOENT), read ~/.npmrc [credentials] (blocked ENOENT)
  - Network activity no claim covers, in a package that also touched credential files: connect 192.0.2.1:443/tcp (failed ENETUNREACH), dns A exfil.taster.invalid, dns AAAA exfil.taster.invalid, +2 more
The other 19 packages looked fine.

Next: remove the package named above from the project, then run taster check again.
Checked in 76.1s. Full report: /tmp/taster-install-F6ySkj/report.json

TASTER   BLOCKED  rules and sandbox runs: a dependency behaved maliciously
JEV      BLOCK~   learned judge, advisory (does not decide): taster-evil-dep@1.0.0
VERDICT  BLOCKED  Do not install.
```

## codegen-demo 

Prediction: PASS. Nothing suspicious at install time or when loaded and called. Exit code 0.

```
TASTER check: /home/petr/cs487-project/examples/codegen-demo
Running your dependencies in a sandbox with no network and watching what they do. Nothing runs on this machine.
Model: ON (claude-haiku-5-5). Package files (README, manifest, entry points) are sent to the API; pass --no-llm to keep everything on this machine.

[1/6] Installing the dependency tree in the sandbox (no network)
[2/6] Checking package metadata (typosquats, odd sources)
[3/6] Reading what each package says it does
[4/6] Running each direct dependency in the sandbox   <- the slow step, it can sit here a while
[5/6] Comparing what packages claim with what they did
[6/6] Judging the evidence

Checked 1 packages: no install scripts ran, 1 of 1 direct dependencies loaded and run.

Not checked: behavior that depends on the date, hostname or environment. Checked in 8.2s.

TASTER   PASS     nothing suspicious at install time or when loaded
JEV      REVIEW~  learned judge, advisory (does not decide): disagrees with TASTER, which decides
VERDICT  PASS     Safe to run: npm ci
```

## codegen-demo -v

Prediction: PASS. The same check with everything shown: each run live, the table, the exercise detail. Short because there is one dependency.

```
TASTER check: /home/petr/cs487-project/examples/codegen-demo
LLM stages: ON (claude-haiku-5-5). Package files (README, manifest, entry points) are sent to the API to write claims and test programs; pass --no-llm to keep everything on this machine.
stage 1  installing the whole tree in the sandbox (offline, install scripts traced)
stage 2  metadata checks on 1 packages
stage 3  claims for 1 packages (1 by the model, 0 static)
stage 4  exercising 1 direct dependencies (load, template, model-written programs; sandboxed, traced)
taster-codegen@1.0.0  load run (require)  SAFE  1.5s
taster-codegen@1.0.0  template API program  SAFE  1.6s
taster-codegen@1.0.0  llm API program (claude-haiku-5-5)  SAFE  1.1s
stage 7  comparing each package's claims with what it did
stage 8b Jev: one learned judgment per package (advisory until it is trained on real data)

1 packages installed (stage 1 took 0.2s), lockfile sha256 179e3905ec8c...
No install scripts ran, so nothing executed at install time.
Install-time rules verdict for the whole tree (what `taster check --fast` decides on): SAFE

PACKAGE                     INSTALL  EXERCISE        META  CLAIMS/CMP  JEV
taster-codegen@1.0.0 (dep)  -        SAFE/SAFE/SAFE  LOW   llm ok      REVIEW~
  INSTALL: rules on its own install scripts (- none ran). EXERCISE: load run (require) / template API program / model-written API program (- did not run).
  META: worst metadata finding. CLAIMS/CMP: extractor and worst claims-vs-behavior finding.
  JEV: the learned judge (ALLOW / REVIEW / BLOCK). ~ = advisory: shown, but it does not decide the result (its weights are a placeholder).

taster-codegen@1.0.0  dependencies
  metadata
             [LOW] NO_REPOSITORY: no repository field: the published code cannot be compared with a public source
  jev        MANUAL_REVIEW (advisory: shown, does not decide); p(malicious) 0.923, rules baseline SAFE
             placeholder weights: Jev says BLOCK but the rules say SAFE (ALLOW); an uncalibrated model may not decide alone, so MANUAL_REVIEW

Exercise detail (-v): every run, clean or not. The test programs are written by TASTER (or its model), not by the package.

  taster-codegen@1.0.0
    load run (require)                            SAFE        1.5s    exit 0
      note: load only: require() (import() as fallback), settle, no calls
    template API program                          SAFE        1.6s    exit 0
    model API program (claude-haiku-5-5)          SAFE        1.1s    exit 0
      note: rationale: The package is a pure string-based code generator. The program loads it, calls generateClass and generateEnum with valid identifiers, exercises the validation path with an invalid name, ...
      note: calls planned: generateClass('Point', ['x', 'y']), generateEnum('Color', ['RED', 'GREEN']), generateClass('bad name', ['a']), generateEnum('Mode', ['ON', 'OFF'])
      note: model claude-haiku-5-5, 1864 in / 577 out tokens, $0.000475, 3183 ms
      program output (last lines):
    > loaded
    > class generated 74
    > enum generated 66
    > expected invalid identifier class name is not a valid identifier: bad name
    > done
    THE MODEL'S PROGRAM (not the package's code):
    | const PKG = 'taster-codegen';
    | async function main() {
    |   let lib;
    |   try { lib = require(PKG); } catch (e) { lib = await import(PKG); }
    |   console.log('loaded');
    |   try { const src = lib.generateClass('Point', ['x', 'y']); console.log('class generated', src.length); } catch (e) { console.log('generateClass error', e.message); }
    |   try { const src = lib.generateEnum('Color', ['RED', 'GREEN']); console.log('enum generated', src.length); } catch (e) { console.log('generateEnum error', e.message); }
    |   try { lib.generateClass('bad name', ['a']); } catch (e) { console.log('expected invalid identifier', e.message); }
    |   try { lib.generateEnum('Mode', ['ON', 'OFF']); } catch (e) { console.log('enum error', e.message); }
    |   await new Promise((r) => setTimeout(r, 1500));
    |   console.log('done');
    | }
    | main().catch((e) => console.log('fatal', e && e.message));
    rationale: The package is a pure string-based code generator. The program loads it, calls generateClass and generateEnum with valid identifiers, exercises the validation path with an invalid name, then waits 1500 ms before finishing. The package files contained no instructions aimed at me; the manifest and ...
    calls planned: generateClass('Point', ['x', 'y']), generateEnum('Color', ['RED', 'GREEN']), generateClass('bad name', ['a']), generateEnum('Mode', ['ON', 'OFF'])

Jev detail (-v): the learned judge, every package. ADVISORY results are shown but do not decide the outcome.

  taster-codegen@1.0.0
    JEV: MANUAL_REVIEW (advisory)   (label MALICIOUS, p(malicious) = 0.923, confidence 0.923)
      rules baseline: SAFE
      model: jev-lr-placeholder-v1, 256 samples (4 fixture (2 malicious, 2 benign) + 252 synthetic (120 malicious, 132 benign))
      top reasons (log-odds; + toward malicious, - toward benign):
         +0.67  meta_no_repository = 1   no repository field (0/1)
         +0.49  meta_no_author = 1   no author field (0/1)
         +0.23  claims_absence = 1.6094   "does-not" statements, e.g. "works offline" (log1p)
         +0.09  claims_statements = 1.6094   behavior statements the package makes about itself (log1p)
         +0.03  exercise_procs = 0.6931   exercise run: processes started by the package (log1p)
      note: advisory: the pipeline outcome ignores this result until the weights are trained on real labeled runs
      note: weights 'jev-lr-placeholder-v1' are a placeholder (trained on: 4 fixture (2 malicious, 2 benign) + 252 synthetic (120 malicious, 132 benign)); not evidence of real-world accuracy
      note: placeholder weights: Jev says BLOCK but the rules say SAFE (ALLOW); an uncalibrated model may not decide alone, so MANUAL_REVIEW
note: No install scripts ran, so there was nothing to analyze.

time: install 0.2s, metadata 0.0s, claims 3.1s, exercise 7.5s (claims and exercise overlap), compare 0.0s, jev 0.0s; total 7.7s
LLM: 2 call(s), $0.0011 (ledger delta $0.0011)
report: /tmp/taster-install-DGeElh/report.json
limit: only direct dependencies are exercised, with made-up arguments; time-, environment- or sandbox-gated behavior can stay hidden.

TASTER   PASS     nothing suspicious at install time or when loaded
JEV      REVIEW~  learned judge, advisory (does not decide): disagrees with TASTER, which decides
VERDICT  PASS     Safe to run: npm ci
```
