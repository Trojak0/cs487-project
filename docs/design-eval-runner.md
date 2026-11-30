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

## Known limits

- **Scratch can leak if the pipeline throws before it reports.** The pipeline's work directory path is unknown then, so
  it stays under the temp directory. It is only ever inside `os.tmpdir()`, but it is not cleaned.
- **No wall-clock timer per sample.** Only the stage timeouts (install 120 s, exercise 30 s per run) bound a sample.
- **Counts only for now.** Rates, the confusion matrix and the miss analysis are the report piece. Until the benign
  half exists there is no false-positive number at all.
- **Popular benign packages are well maintained**, so the false-positive rate from them will be a lower bound.
