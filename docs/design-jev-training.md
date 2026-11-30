# Jev training and evaluation plan (stage 8b), written before any training run

This file fixes the question, the data, the baselines and the pass/fail criteria **before** a model is fitted. If a number below changes after the first training run, that change is a finding, not an edit: record it at the bottom under "Deviations" with the reason.

## The question

Does a learned judge, trained on our real evaluation rows, add anything to the rules? Concretely: can it move the malicious samples the rules did not credit out of "looks fine", without sending clean benign packages to a person?

## Data

- **Source:** the `jev` block of the rows in the no-LLM arm's `results.json` (v2). The model arm duplicates those rows and is not used.
- **Rows used:** rows that ran (a feature vector exists). Expected 39: 17 malicious, 22 benign. The 21 FAILED rows (13 malicious, 8 benign) have no behavior to learn from. They are reported next to the results and never counted as detections or misses. Note that FAILED correlates with the malicious label (13 of 21), which is a property of our sandbox (no network), not a feature the model may use.
- **Label:** the sample's group (malicious draw or benign draw). Never the rules' verdict.
- **Rules as an input:** the `rules_*` features come from `decisiveRules`. They are inputs like any other and are also the first baseline.

## Models

1. **Primary (behavior-only):** `install_*`, `exercise_*`, `rules_*`, `claims_*`, `cmp_*` features. Features constant across the training rows are dropped, and the dropped list is reported.
2. **Diagnostic (with metadata):** the primary features plus `meta_*`. Trained only to measure the sampling shortcut: our benign half is popular, well-maintained packages and our malicious half is obscure ones, so `meta_*` separates the groups by how we sampled. If the diagnostic scores far better than the primary, that gap is a finding about our data. It is never shipped and never counted toward the criteria.
3. Both are L2-regularized logistic regression. The regularization strength is chosen by an inner cross-validation inside each training fold. It is never chosen by looking at the held-out row.

## Evaluation

Leave-one-out: for each of the 39 rows, fit on the other 38, predict that row. Calibration (the map from score to probability) is fitted inside the training fold as well.

Baselines, on exactly the same rows:
- **Prior:** always predict the training fold's malicious fraction.
- **Rules as a classifier:** malicious if the pipeline outcome is BLOCKED or REVIEW with the sample itself blamed (the eval counting rule), else benign.
- **Placeholder Jev:** the shipped weights, unchanged.

Reported for every model: log loss, Brier score, the confusion at the shipped thresholds (ALLOW p <= 0.05, BLOCK p >= 0.90, else MANUAL_REVIEW), and the list of rows that moved relative to the rules, by name.

## Criteria (all four must hold for the primary model)

1. **Probability quality.** Leave-one-out log loss is lower than the prior's and lower than the placeholder's.
2. **Safety.** Zero malicious rows receive ALLOW (p <= 0.05), measured on the learned score before the floor is applied.
3. **Usefulness.** Of the 7 malicious rows the rules did not credit (6 passed, 1 flagged only through a dependency), at least 2 receive MANUAL_REVIEW or BLOCK, and at most 2 of the 16 clean-pass benign rows are moved out of ALLOW.
4. **Not luck.** Repeat the full leave-one-out run 200 times with the labels shuffled. The real run's criterion-3 result must be better than at least 95% of the shuffled runs (p < 0.05).

## Outcomes

- **All four hold:** set `calibratedOnRealData` for the primary model's weights. Jev stays `advisory: true`. 39 rows is evidence the idea is worth pursuing, not enough to let it overrule the rules, and the writeup says so.
- **Any fails:** Jev stays advisory exactly as it is. The result is the table, the reason, and a rough estimate of the number of samples needed (from how the leave-one-out loss changes as the training set grows).

## Threats to validity (stated now)

- 39 rows, and 65 candidate features: overfitting is the default expectation. Regularization and leave-one-out are the guard, not a cure.
- The two groups differ in more than maliciousness (popularity, age, size). Behavior-only features reduce this; they do not remove it (for example, a package with no install script is both "more likely benign here" and "less likely to show behavior").
- The 13 malicious FAILED rows are the ones most likely to be interesting and are absent from training.
- Thresholds (0.05, 0.90) and the criteria numbers above were chosen as defensible, not tuned. They are fixed.
- We do not tune rules on the 30 drawn samples (CLAUDE.md, eval rule). Any pattern the model finds is a lead for a fresh draw, not a rule change.

## Clarifications written before the first training run

These fill in details the plan left open. They change no threshold and no criterion.

- **Model detail.** Features constant across all 39 rows are dropped (this uses no labels). Each feature is standardized with the training fold's mean and spread only (a spread of 0 is treated as 1). Logistic regression with the penalty `lambda/2 * ||w||^2` on the weights and none on the intercept, fitted by Newton's method. `lambda` comes from the grid {0.01, 0.03, 0.1, 0.3, 1, 3, 10, 30}, chosen by a 5-fold stratified inner cross-validation (folds assigned by rank within class, no randomness) on the training fold only; a tie goes to the larger `lambda`. No second calibration step.
- **Criterion 3 counting.** "Moved out of ALLOW" means the learned probability is above 0.05. The 7 uncredited rows are the malicious rows with `blamed = false`; the 16 clean-pass rows are the benign rows whose pipeline outcome is PASS.
- **Criterion 4 statistic.** `T = rescued/|uncredited| - pushed/|clean pass|`, recomputed under each label shuffle with the same definitions applied to the shuffled labels. The shuffles use a seeded generator (seed `taster-jev-2026-11`). The one-sided p-value is `(1 + #{shuffled T >= real T}) / (200 + 1)` and must be below 0.05.
- **Both models are run once on the real rows.** The primary (behavior-only) model decides the criteria. The diagnostic (with `meta_*`) is reported next to it and counted for nothing.

## Deviations

(none yet)
