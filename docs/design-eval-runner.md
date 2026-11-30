# Evaluation runner (Chunk B, piece 9)

What it is: the loop that puts each drawn sample through the **real pipeline** (`checkProject`, the same code
`taster check` runs) and records one row per sample. It is the first thing that executes real malware, so it runs
on the VM only, and only through the pipeline's sandboxed install.

## Decisions (and why)

- **Whole pipeline per sample, not install-only.** Each tarball becomes a one-dependency project
  (`dependencies: { sample: "file:vendor/sample.tgz" }`, tarball copied byte for byte), so the stages the demo
  uses (install, metadata, claims, exercise, compare, Jev) all see it. Install-only would score a tool we do not ship.
  The fixed alias `sample` is how a row finds the sample's own package in the report.
- **Four categories, fixed before any result exists.** `BLOCKED` = **detected**, `REVIEW` = **flagged**,
  `PASS` = **missed**, `FAILED` = **could-not-run**. A could-not-run row is never a detection and never a miss; it is
  left out of every rate and listed by name. Choosing these after seeing results would let us tune the score.
- **First arm is `--no-llm`.** Reproducible, and no malware text goes to the API. The model arm (`--llm`) is its own
  result file, never mixed in.
- **Strictly sequential, resumable.** One sandbox host, so one sample at a time. `results.json` is rewritten
  (write, then rename) after every sample; rerunning does only what is left.
- **Refuses to mix runs.** Another arm, draw, feature set, rows not in the draw, or a file it cannot read: error, and
  the file is left untouched.
- **Each row keeps the inputs Jev saw** (feature values by name, which were missing, the rules verdict), so Jev 8b can
  train on real rows without re-running anything.

## Which version made the rows

`results.json` records the tool's git commit and whether the working tree had uncommitted or untracked files
(`tool: {commit, dirty}`). A result is only worth citing if it says which code produced it, and a file must never hold
rows from two versions: the pilot showed why, since a fix landed halfway through. So:
- resuming refuses when the commit differs (use another `--out`);
- a run on a dirty tree is allowed (it logs a warning) but can never be resumed, and no run can resume it;
- if git cannot say (missing, or any step failing), the run does not start. A failed status check is never "clean".
The file format is version 2; version 1 files (the pilot) are refused with a version message.

## Counting rule (decided 2026-11-30, from the pilot)

The four categories stay exactly as fixed. On top of them, for malicious samples: a flag or detection counts for
the sample only if the package it blames is the sample (or the blame list includes it). A flag that blames only a
dependency is reported separately as "flagged via a dependency", by name. The could-not-run rows are broken down:
judged SUSPICIOUS or MALICIOUS before the install broke (own package, or a dependency only), or nothing at all.
On the benign half any flag is a false positive, whoever is blamed. Every ambiguity goes against us: recall is an
underestimate, the false-positive rate an overestimate. `byStage` and `reasons[].package` in each row already
hold what the report needs.

## The pilot (30 malicious samples, `--no-llm`, the tool before the injection fix)

5 detected, 7 flagged, 5 missed, 13 could-not-run. Under the counting rule: 5 detected and 5 flagged on the sample
itself, 2 flagged through dependencies only (`@mastra/google-drive`, `@mastra/docker`); of the 13 could-not-run,
4 were judged SUSPICIOUS on the sample's own scripts before the install broke, 5 only through a dependency (four
`sqlite3`, one `ltidisafe`), 4 had nothing (three unresolvable dependencies, `pydantic`). All five misses ran the
load and template exercise and both came back SAFE (the model run was off); 4 of 5 declare no install script. These
are counts from a pilot, not rates. The final runs go on the final code, in a fresh `--out`.

## Known limits

- **Scratch can leak if the pipeline throws before it reports.** The pipeline's work directory path is unknown then, so
  it stays under the temp directory. It is only ever inside `os.tmpdir()`, but it is not cleaned.
- **No wall-clock timer per sample.** Only the stage timeouts (install 120 s, exercise 30 s per run) bound a sample.
- **Counts only for now.** Rates, the confusion matrix and the miss analysis are the report piece. Until the benign
  half exists there is no false-positive number at all.
- **Popular benign packages are well maintained**, so the false-positive rate from them will be a lower bound.
