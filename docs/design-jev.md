# Jev: the learned judge (stage 8b)

Jev is a second opinion over everything the pipeline saw. The rules judge (`src/verdict/verdict.js`) stays the floor and the baseline; Jev adds a calibrated probability, a decision with a "not sure" band, and the reasons that moved the score.

```
 install evidence ┐
 exercise evidence├─► 65 features ─► logistic score ─► calibration ─► thresholds ─► floor ─► placeholder guard ─► JevResult
 rules verdict    │   (features.js)    (model.js)      (calibrate.js) (thresholds.js)                              (advisory?)
 metadata, claims,┘
 comparison
```

## What it reads (`src/jev/features.js`)

A fixed, named, ordered list of 65 features (`FEATURE_NAMES`, version `jev-features-v1`): flags (0/1) or `log1p(count)`. Six `missing_*` flags say which stage was absent, so "nothing happened" and "nothing was run" are different inputs. Install and exercise evidence use the same 19 run features, kept in separate slots; evidence in the wrong slot is refused. Weights are validated against the feature list when loaded: a weight multiplying the wrong feature is a silent, total failure, so a mismatch refuses to load.

## How it decides (`src/jev/thresholds.js`)

- p <= 0.05 ALLOW, p >= 0.90 BLOCK, in between MANUAL_REVIEW. Lopsided on purpose: a wrong ALLOW runs malware on a developer's machine, a wrong BLOCK costs a few minutes. Starting values, to be set from the measured false-ALLOW rate.
- **The floor.** Jev can never ALLOW past a rules HIGH finding, a metadata HIGH finding, `CLAIM_CONTRADICTED`, `INJECTION_ATTEMPT` or prompt-injection markers in the package text. The floor raises ALLOW to review; it never produces BLOCK by itself (the rules' known false positives are where a person plus a calibrated model should beat a hard block).
- **The placeholder guard.** While the weights are not trained on real labeled runs, Jev may only agree with the rules or ask a person: a confident disagreement becomes MANUAL_REVIEW, and an unsure Jev defers to the rules (an uncalibrated "not sure" is not a signal; counting it as one put 13 of 18 benign packages of `examples/mandelbrot` in front of a person). The floor is applied after the guard.

## Advisory until calibrated (decided with Petr)

`JevResult.advisory` is `true` unless the weights were trained on real data (`calibratedOnRealData === true`). An advisory result is shown everywhere (table column `ALLOW~`, details, `-v`, `--json`), including confident disagreements with the rules, but `combineOutcome` ignores it: only a literal `advisory: false` lets Jev decide. Why: the shipped weights are a placeholder fit on invented profiles, so without this their only effect on outcomes would be false alarms from our own made-up priors (CLAUDE.md principle 7, "no scores until there is data"). One flag flips it once real weights exist, so turning Jev on is a data decision, not a code change.

## Differences from the overnight version

- `jevJudge` requires the rules verdict as input and refuses a missing or UNKNOWN one. Our `judge()` needs the install outcome, and the pipeline already holds the verdict that decides (`decisiveRules`: install scripts, load runs, any MALICIOUS API run), so Jev reads that one and never computes its own.
- `JevResult` gains `advisory`.
- The pipeline runs Jev in its own stage with its own timing, on the worst exercise run (`worstExerciseRun`); a Jev crash is FAILED for that package.
- Not yet ported (piece 8b, needs real eval rows): training, calibration fitting, the synthetic profiles, `jev:train`, `jev:eval`.

Known limits are in `docs/STATUS.md` ("Jev:" rows).
