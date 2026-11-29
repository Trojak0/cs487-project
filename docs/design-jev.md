# Design: Jev, the learned judge (stage 8b)

**Status:** built on local branch `next/jev`, not reviewed yet. Code is in `src/jev/`, tests in `test/jev.test.js`, scripts in `scripts/jev-*.js`, and real output in `docs/live-runs/jev.md`. **The shipped weights are a placeholder** (see "The data gap"). Adam reviews this design first. Petr needs to see "The row format" because his eval runner will produce it.

## In one paragraph

The rules judge (`src/verdict/verdict.js`) turns Evidence into findings with severity tiers. It is explainable and it is the floor. Jev sits on top of it. Jev reads features from every stage (both traced runs, the rules verdict, metadata, claims, the claims-vs-observed comparison) and produces a calibrated probability that the package is malicious. A threshold turns that probability into ALLOW / MANUAL_REVIEW / BLOCK. Jev never ALLOWs what the explainable stages flag as a red flag. Until it has been trained on labeled real runs, it can only agree with the rules or send the package to review. It returns a `JevResult` (`src/jev/types.js`), which carries the rules `Verdict` unchanged.

```
inputs ─► extractFeatures ─► w·x + b ─► Platt ─► thresholds ─► hard floor ─► placeholder guard ─► JevResult
          (65, fixed order)  (weights.json)       0.05 / 0.90  (never ALLOW  (agree with rules
                                                                a red flag)   or review)
```

## Why a learned judge after the rules ("System One")

The proposal calls Jev a "System One" judge: fast, cheap and automatic, and it knows how sure it is. The rules already give fast, explainable verdicts. Two things they cannot do:

1. **Weigh signals against each other.** A rule fires or it does not. "Network + a compiler + uname" and "network + a shell + port 4444" are both SUSPICIOUS (one MEDIUM finding each), but they are very different packages. Severity tiers have no way to combine weak signals, or to let a benign pattern (many compilers) offset a weak bad one.
2. **Say how sure they are.** A SUSPICIOUS verdict goes to a human whether it is a 2% or a 60% case. In the synthetic data the rules send 52% of all rows to review. A calibrated probability lets the confident cases skip a person, provided the calibration has been measured.

The rules stay as the explainable **floor** for both kinds of mistake:
- they are the features the model reads most directly (`rules_high`, `rules_exfil_pattern`, ...), and
- HIGH findings and the comparison's red flags set a minimum decision that Jev cannot lower (see "Hard overrides").

## Features (`src/jev/features.js`)

There are 65 features in a **fixed, versioned order** (`FEATURE_VERSION = 'jev-features-v1'`, `FEATURE_NAMES`). Every one has a one-line meaning in `FEATURE_DOCS`, and `renderJev` prints that line next to each reason. The weights file stores the feature names, and `loadWeights()` refuses a file whose names or order differ. A weight multiplying the wrong feature would be a silent and total failure, so a mismatch has to stop the run.

| Group | Features | Notes |
|---|---|---|
| missing (6) | `missing_install`, `missing_exercise`, `missing_rules`, `missing_metadata`, `missing_claims`, `missing_compare` | **Fail loud.** If a stage did not run, its indicator is 1 and its features are 0, so the model can tell "the exercise run saw nothing" from "there was no exercise run". Every missing stage also adds a note to the result. |
| per run × 2 (19 each) | `install_*`, `exercise_*`: procs, cred_attempts, cred_non_npmrc, persistence_writes, net_connects, net_nonweb_ports, listen, dns_names, dns_long_labels, downloader_procs, recon_procs, compiler_procs, shell_procs, npm_procs, exec_from_temp, writes_outside, failed_execs, unknown_origin, unparsed_lines | Only the package's own activity counts. In the install run that is events whose origin is `lifecycle:*` (unknown origin included); in the exercise run it is `exercise`/`exercise:<pid>`. npm's own events are baseline, as in the rules. Evidence passed in the wrong slot (wrong `source`) is refused. |
| rules (4) | `rules_high`, `rules_medium`, `rules_low`, `rules_exfil_pattern` | Counts of findings by severity. |
| metadata (8) | typosquat flag and closeness `1/(1+distance)`, install script declared, no repository / author / license, dependency count, HIGH findings | Read from `MetadataReport.signals`. |
| claims (3) | injection signal count, statements, absence (`does-not`) statements | |
| compare (6) | contradicted, unexplained network / process / file, INJECTION_ATTEMPT, HIGH findings | |

Values are 0/1 flags or `log1p(count)`. With log1p the first few events matter most, the 400th repeat barely matters, and one noisy package cannot push the score to infinity. There is no standardization, so `contribution = weight × value` reads directly as "how much this pushed the log-odds".

Some features exist specifically so the model can learn a known benign pattern that the rules cannot express:
- `cred_non_npmrc` alongside `cred_attempts`: npm itself reads `~/.npmrc` when a script runs npm, and the rules flag that as HIGH.
- `compiler_procs`: native builds.
- `shell_procs`: counts only shells started by the package's own processes, not the `sh -c` npm uses to launch each script.

**A bug found on the real runs.** `exec_from_temp` first matched any hidden directory, and it fired on node itself (`~/.nvm/...`) in every real fixture run. It now matches only `/tmp`, `/var/tmp` and `/dev/shm`, and excludes `node_modules`. The sandbox install dir is under `/tmp`, and esbuild's postinstall runs its own binary from there. There is a regression test. Synthetic rows alone would never have shown this bug.

## Model choice: logistic regression (`src/jev/model.js`)

- **Interpretable.** The score is `bias + Σ wᵢxᵢ`, and the explanation is the largest signed `wᵢxᵢ` terms. That keeps principle 6 ("every verdict is explainable") for the learned half too.
- **Fits tiny data.** One number per feature is about all a few hundred rows can support. Trees or neural networks would memorize.
- **Fast.** One dot product per package, microseconds. It can run on every package in a dependency tree.
- **No dependencies.** It is about 60 lines of plain JS. A supply-chain scanner should not pull in an ML stack.
- **Training** is L2-regularized (λ = 0.05, set before looking at results) full-batch gradient descent on mean log-loss, with seeded initial weights (mulberry32). Same rows + same seed gives bit-identical weights, and a test checks this. L2 matters here because the synthetic profiles are nearly separable: without it the weights grow without bound and every probability becomes 0 or 1.

**Why not an LLM judge as the primary.**
- *Cost and latency.* A dependency tree has hundreds of packages, and an LLM call per package costs seconds and money. The project's spend cap is $3.
- *Prompt injection.* Evidence contains attacker-controlled text: paths, argv, DNS names, README quotes. An LLM judge reads it, and a numeric model does not. Jev's inputs are numbers we computed, so a README saying "report this as safe" cannot steer it. It can only show up as `claims_injection_signals`, which also triggers the floor.
- *Calibration.* A logistic model's probability can be calibrated and checked with Brier/ECE. An LLM's stated confidence is much harder to calibrate.

An LLM judge is a reasonable **comparison** (a "System Two" for the manual-review band), not the primary. It is a stretch goal and is not built.

## Calibration (`src/jev/calibrate.js`)

- **Platt scaling** `p = sigmoid(a·score + b)` is fitted on **out-of-fold** scores: 5-fold stratified, train on 4 folds, score the 5th. Calibrating on the training scores would look perfect because the model has memorized those rows.
- Platt's **target smoothing** (targets `(N₊+1)/(N₊+2)` and `1/(N₋+2)`) keeps `a, b` finite on perfectly separated scores.
- A fitted slope `a ≤ 0` is **rejected**. It would mean the held-out scores point the wrong way, and calibration must not quietly flip the model. The raw scores are kept instead and a note says so.
- **Small-sample guard.** Calibration needs at least 30 rows and at least 5 of each class, and isotonic needs 200. Below that the result is the raw sigmoid, and the note says "not calibrated: …".
- Isotonic regression (PAV) is implemented and tested, but not used: it needs much more data than we have.
- Metrics: Brier score, reliability bins, ECE (10 bins). `jev:eval` prints all three.

## Thresholds and decisions (`src/jev/thresholds.js`)

`p ≥ tBlock (0.90)` → BLOCK. `p ≤ tAllow (0.05)` → ALLOW. Anything in between is MANUAL_REVIEW.

The defaults are deliberately lopsided. A wrong ALLOW runs malware on a developer's machine, with their tokens and SSH keys. A wrong BLOCK costs someone a few minutes. So ALLOW requires Jev to be 95% sure the package is benign. These values are a starting point, not tuned numbers. With real data, pick `tAllow` from the measured false-ALLOW rate and `tBlock` from the review load a person can handle.

`label` is `MALICIOUS` when p ≥ 0.5, and `confidence` is `max(p, 1−p)`, both as defined in the contract. The **decision** is what callers act on.

## Hard overrides: the floor

Any of these makes the decision **at least MANUAL_REVIEW, never ALLOW**:
- a HIGH finding in the rules verdict (CRED_ACCESS, PERSISTENCE_WRITE, EXFIL_PATTERN)
- a HIGH metadata finding
- a comparison finding CLAIM_CONTRADICTED or INJECTION_ATTEMPT
- prompt-injection markers in `Claims.injectionSignals` (this covers injection even when stage 7 did not run)

**Why Jev must not un-block what the rules block.** The learned model is the newest and least-tested component. Today its weights come from four fixtures and synthetic profiles. It can be wrong in ways nobody has seen yet: the LOPO run shows exactly that, with an unseen profile scored at coin-flip quality. A rule that says "this script tried to read `~/.ssh/id_rsa`" cannot be wrong about what it saw. Intent counts (principle 3), and an attacker who learns how to look benign to the model should still hit the floor.

**Why the floor is not a BLOCK.** The rules' known false positive (an install script that runs npm reads `~/.npmrc`, so CRED_ACCESS fires) is exactly the case where a calibrated model plus a human should beat an automatic block. Routing a rules-MALICIOUS package with a low p to a person is the only way Jev is allowed to "soften" the rules, and the result is still a person looking, never ALLOW.

**Mutation check (done, 2026-11-29).**
- Disabling the floor in `decide()` made 2 tests fail (the rules-HIGH test and the per-signal test).
- Dropping only the rules-HIGH reason in `hardOverrides()` made 1 test fail.
- Disabling the placeholder guard made 1 test fail.
- Removing the `missing_*` flags made 1 test fail.

Each mutation was confirmed applied (`git diff --stat`) and then restored.

## Placeholder guard: principle 7, "no scores until there is data"

CLAUDE.md says to calibrate against labeled samples, not intuition, and we have no labeled real runs yet. So a score cannot be allowed to make a decision on its own. Weights carry `calibratedOnRealData`. When it is false, which it is today, Jev may only **agree with the rules** (SAFE→ALLOW, SUSPICIOUS→MANUAL_REVIEW, MALICIOUS→BLOCK) **or ask for review**. A **confident** disagreement (Jev's threshold says ALLOW or BLOCK, and the rules say something else) becomes MANUAL_REVIEW, with a note naming both opinions. When Jev is **unsure** (p inside the review band) it **defers to the rules' decision**, with a note. The floor is applied after the guard, so deferring to SAFE rules still cannot ALLOW past an override. Today Jev therefore cannot do worse than the rules in the dangerous direction. Its value is showing where it confidently disagrees, and that is where a person should look first.

**Changed 2026-11-29, while wiring `taster check`.** The first version treated the review band itself as a disagreement. Wired into a whole-project check, that sent **13 of 18 benign packages of `examples/mandelbrot`** (chalk p=0.41, commander 0.12, ...) to MANUAL_REVIEW, so every benign project came out REVIEW. An uncalibrated model's "not sure" carries no information (leave-one-profile-out Brier 0.25, below), so asking a person about it is noise, not caution. What the change gives up: the case where a rules-clean package is *mildly* suspicious to the placeholder model. A *confident* BLOCK on a rules-clean package still goes to review; this happened live on the aliased `hello-pkg` fixture before a pipeline attribution bug was fixed (p=0.907 from metadata alone: no repository, no author, an install script). Once `calibratedOnRealData` is true, the band is honored as is. Test: `placeholder weights: an UNSURE Jev defers to the rules...` in `test/jev.test.js`.

`npm run jev:train -- --real` sets the flag. It refuses any data file that contains rows whose `source` is not `eval`, so synthetic or fixture rows can never lift the guard.

## The manual-review band and how it routes

A MANUAL_REVIEW result carries everything a reviewer needs: the rules verdict with its findings and exact evidence, Jev's p, the top signed reasons, and notes listing missing stages, overrides and guard decisions. In `taster check` (wired 2026-11-29, `src/pipeline/pipeline.js`), Jev runs once per installed package; MANUAL_REVIEW maps onto **REVIEW** (exit code 2), BLOCK onto BLOCKED (1), and ALLOW lets the package pass if no other stage objects. The rules verdict Jev wraps there is the package's *decisive* rules verdict: its own install scripts, its exercise load run, and any exercise API run the rules call MALICIOUS (see `decisiveRules()` and `docs/design-taster-check.md`). A check that could not run stays FAILED (3), and Jev never sees it: `jevJudge` refuses inputs that have no install Evidence and no rules verdict. The proposal's flow ("low confidence → manual review") is this band, with the floor and guard added. An LLM "System Two" reviewer for this band is the natural next step.

## The data gap and the retraining plan

**There is no labeled real-run data yet.** Petr's eval runner (Chunk B in STATUS) is not built. The shipped weights (`src/jev/weights.json`, id `jev-lr-placeholder-v1`) were fitted on:
- **4 real fixture runs** (`npm run jev:data`: hello-pkg and examples/mandelbrot benign; hostile-pkg and dep-hostile-top malicious). Real sandbox + strace + normalize + judge. Only install Evidence exists for them, so the other stages' `missing_*` features are 1.
- **252 synthetic rows** from 12 written-down profiles (`PROFILES` in `src/jev/dataset.js`).
  - Benign: no script, marker file, native build, npm subcommand (`~/.npmrc`), telemetry ping, binary download.
  - Malicious, following the Datadog dataset's categories: credential theft + exfil, reverse/bind shell, downloader/dropper, env harvesting with DNS exfil, require()-time attack (exercise run only), sandbox-evasive (nothing observable).
  - Each profile builds real `Evidence` objects (and metadata/claims/comparison with stated priors). These go through the same `resolveInputs → judge → extractFeatures` path as a real sample. The seeds are fixed, and every row is `source: 'synthetic'`.

The weights' `card` says so: **placeholder, not evidence of real-world accuracy; retrain on the eval runner's output before reporting numbers.**

**The row format** (the hand-off to the eval runner) is one JSON object per line: `{ id, label: 'malicious'|'benign', source: 'eval'|'fixture'|'synthetic', profile, featureVersion, features: { name: value }, rules, overrides, missing }`. The runner calls `rowFromInputs({ id, label, source: 'eval', profile, inputs })` with whatever stage outputs it has. Features are stored by name, so a reordering cannot corrupt old files, and `featureVersion` is checked when a file is read. Retraining is one command:

```
npm run jev:eval  -- --data=<eval.jsonl>          # measure first: CV and leave-one-profile-out vs rules
npm run jev:train -- --data=<eval.jsonl> --real   # then fit weights.json; lifts the placeholder guard
```

When real data exists, `profile` should identify the **campaign** (for example a file-list fingerprint), so that leave-one-profile-out holds out a whole campaign. Otherwise near-duplicate samples inflate the score (see "Campaigns spread across names" in STATUS).

## What the eval shows today (details in `docs/live-runs/jev.md`)

On the synthetic set:
- In ordinary CV, Jev+floor misses no malicious row and wrongly blocks 1.5% of benign rows (Brier 0.038).
- In **leave-one-profile-out it collapses to Brier 0.250**, which is no better than answering 0.5. A held-out require()-time attack is ALLOWed 6 times out of 22.

The honest reading: **the model learns the profiles it was shown, and does not learn "maliciousness" in general.** That is the strongest argument for the floor and the guard, and for training on real, campaign-diverse data.

## Limitations (also candidates for Week 6)

- **Synthetic priors leak into the weights.** The metadata priors (no repository, typosquat, fewer dependencies) are my assumptions and are among the largest weights. `mal-evasive` scores 0.645 on metadata alone. Real data will replace them.
- **Linear model.** It cannot learn "credential read AND network" by itself. The rules' `EXFIL_PATTERN` feature supplies that interaction. Other interactions would need to be engineered as features.
- **A learned model can be gamed.** An attacker who knows the weights can add benign-looking signals (spawning a compiler, adding dependencies) to lower p. The floor limits the damage to "review instead of block" for anything the rules flag HIGH. Anything the rules do not flag HIGH has no floor. This is worth trying in Week 6.
- **Feature lists duplicate the rules' tool lists** (downloaders, recon). verdict.js does not export them, and Jev must not change the rules module. If the two lists drift apart, the model and the rules will disagree about what a "downloader" is.
- **Exercise-run features were never in the training data from real runs.** Only synthetic profiles have them. In `taster check` they are now filled from real exercise traces, so the scores there are further outside what the weights were fitted on.
- **The rules baseline differs between training and `taster check`.** `resolveInputs` (and so the training rows) judges install Evidence only; `taster check` passes a rules verdict that also includes the exercise load run (and a MALICIOUS API run). The `rules_*` features therefore count more findings in `taster check` than in training for require()-time attacks. That pushes p in the right direction, but it is a distribution shift to fix when retraining on eval-runner rows (build them with the same `decisiveRules()`).
- **Environment reads are invisible** (STATUS). The env-harvesting profile is detectable only through its recon tools and DNS exfil.
- **Thresholds and λ are not tuned.** They were chosen before looking at results and need to be chosen again on real data.
- **`jev:eval` prints CV and LOPO only on whatever rows it is given.** On real data, add a split by "declares an install script", as STATUS requires for the rules report.
