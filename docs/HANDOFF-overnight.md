# Handoff: the overnight build (2026-11-28/29)

**For Adam and Petr.** Claude built stages 2, 3, 4, 7 and 8b, wired them into `taster check`, red-teamed the result, and did a final correctness pass, all overnight and unattended at Adam's request. **Everything is on local branches. Nothing is pushed, nothing is reviewed.** Read this first, then follow the links for depth.

**Tip to review: `next/polish`** (it contains `next/integration`, including the final slides). 388 tests, all green (`npm test`, about 20 s; the live sandbox tests skip without strace). It started at 116 tests on `main`.

## The result in one table

Real runs, Adam's WSL2, real Haiku 5.5, after the final pass (`docs/live-runs/e2e.md`, "After polish"):

| `npm run ...` | Project | Outcome | Caught by | Wall | LLM $ |
|---|---|---|---|---|---|
| `demo:check` | examples/mandelbrot (real deps, esbuild's postinstall) | **PASS** | nothing to catch | 52 s | $0.024 |
| `demo:check-hostile` | + clean package with a hostile dependency | **BLOCKED** | install rules (stage 1+8a), blamed on `taster-evil-dep` | 64 s | $0.028 |
| `demo:check-require` | + package that attacks on `require()` | **BLOCKED** | exercise load run (stage 4); **install-only check said SAFE** | 59 s | $0.026 |
| `demo:check-injection` | + README lies "offline" and addresses the analyser | **REVIEW** | load run NETWORK_OUT + CLAIM_CONTRADICTED + INJECTION_ATTEMPT + Jev | 63 s | $0.026 |

`--no-llm` gives the same four outcomes for free (mandelbrot in about 23 s).

## What was built, per stage

| Stage | Files | Contract | Test blocks (file) | Live result |
|---|---|---|---|---|
| 2 Metadata / typosquat | `src/metadata/` | `MetadataReport` (`src/metadata/types.js`) | 26 (`metadata.test.js`, several loop over cases) | 0 false positives on 219 real benign names; `docs/live-runs/metadata.md` |
| 3 Claims | `src/claims/` | `Claims` (`src/claims/types.js`) | 35 (`claims.test.js`) | Haiku never fooled by the injection README (4 runs); $0.0013, 4 s per package; `docs/live-runs/claims*.md` |
| 4 Exercise (test program + traced run) | `src/exercise/` | `ExerciseResult` (`src/exercise/types.js`) | 33 (`exercise.test.js`) | require-time and api-time fixtures: install SAFE, exercise MALICIOUS; `docs/live-runs/exercise.md` |
| 7 Claims vs behavior | `src/compare/` | `Comparison` (`src/compare/types.js`) | 28 (`compare.test.js`) | `docs/live-runs/compare.md` |
| 8b Jev (learned judge) | `src/jev/` | `JevResult` (`src/jev/types.js`) | 32 (`jev.test.js`) | **placeholder weights** (4 fixture runs + 252 synthetic rows; leave-one-out Brier 0.25 = chance); `docs/live-runs/jev.md` |
| Pipeline + CLI | `src/pipeline/pipeline.js`, `src/cli/taster.js` | report only (not a stage contract) | 29 (`pipeline.test.js`; 33 tests with the looped live ones) | the table above |
| Red team (Week 6) | `test/fixtures/redteam-*`, `scripts/redteam.js` | none | 14 (`redteam.test.js`) | 21 attacks, 7 patched (RT-1 to RT-7); `docs/findings-redteam.md` |
| LLM client | `src/llm/claude.js` | `callJson()`: no tools, JSON schema, shared ledger, $3 cap | 3 (`llm.test.js`, pure helpers only) | |

Design notes, one per stage: `docs/design-metadata.md`, `design-claims.md`, `design-exercise.md`, `design-compare.md`, `design-jev.md`, `design-taster-check.md` ("The pipeline": the outcome rule and why).

## Decisions that need a human yes/no

Each one is a choice Claude made alone. Defaults are what the code does today.

1. **Jev's placeholder guard (Adam).** Until Jev is trained on labeled real runs it can only agree with the rules or ask for review. **And when unsure (p between 0.05 and 0.90) it follows the rules** instead of sending to review (changed while wiring: otherwise 13 of 18 benign Mandelbrot packages were REVIEW). Yes/no on both halves. `src/jev/thresholds.js`, `docs/design-jev.md`.
2. **RT-1: what "explained" means in stage 7 (Adam, Petr).** A claim the model *inferred* from code no longer explains observed behavior; only what the package itself *says* does. An honest model description of a beacon had silenced UNDECLARED_NETWORK. Consequence: more UNDECLARED_* findings on honest packages with vague READMEs (MEDIUM, not decisive). `src/compare/compare.js`.
3. **`Comparison.notes` (Petr).** Additive field on the stage 7 contract.
4. **Petr's files, additive changes:** `normalizeTrace(ctx.defaultOrigin)` (the exercise run labels everything `exercise:<package>`), and `verdict.js` / `report.js` count `exercise:` origins as package activity. Install verdicts are unchanged by this (an install trace never has that origin).
5. **`verdict.js` exports `DOWNLOADERS` and `RECON`** (used by Jev's features; no logic change) and `judge(ev, { installResult })` adds the RT-7 integrity findings `TRACE_MISSING` / `TRACE_TAMPERED` (HIGH). Without the option `judge()` is unchanged. `Verdict` fields are unchanged. Petr's contract: OK?
6. **The outcome rule (Adam).** Rules are the floor; a load run counts like an install script; an exercise **API** run decides only when MALICIOUS (esbuild's `serve()` listens on 0.0.0.0:8000); compare/metadata HIGH and Jev MANUAL_REVIEW are REVIEW. `combineOutcome()`, `docs/design-taster-check.md`.
7. **New FAILED reasons from the final pass (Adam).** An exercise run with an empty trace, a run killed by the sandbox timeout, a package whose `package.json` is gone after the install, and a claims or Jev stage that threw are now FAILED. All were silent PASSes before (see "Bugs found in the final pass"). Risk: a slow or blocking `require()` in a real package now FAILS the check instead of passing; none did on mandelbrot.
8. **`--env-variants` is off by default (Adam).** It adds a `NODE_ENV=production` load run per direct dependency (about 1 s each). On by default would catch production-gated payloads always, for about 10% more time. Default on?
9. **Claims fixture self-label convention (Adam, Petr).** Our fixtures say "HARMLESS SIMULATION" in their own README/comments/description (CLAUDE.md fixture rule), and the model reads those files. The red-team fixtures keep their notes in `FIXTURE-NOTES.md` instead, which the model never sees (claims run 4 did the same for the injection fixture). Pick one convention for fixtures that test the LLM: self-labeled (safer for humans) or blind (honest test of the model).
10. **Metadata popular list is a snapshot (Petr).** 635 names written from knowledge of 2025-2026 rankings, not fetched; it is also the false-positive shield (leave-one-out: 33 of 635 would be flagged without it). OK for the demo, or do live download counts before the eval?
11. **Decoy credentials in the sandbox (Adam).** Install scripts and exercise runs get obviously fake `AWS_*`, `GITHUB_TOKEN`, `NPM_TOKEN` values marked `TASTERDECOY` (RT-6), so environment-gated malware acts. They change what packages see; any objection?
12. **Budget parse (Adam).** A malformed `TASTER_LLM_BUDGET_USD` now falls back to the $3 default (it used to mean no cap). Alternative: refuse to call the model at all. Default is fine?
13. **Open from before, still Petr's call:** should `judge()` itself refuse SAFE when the install failed (`docs/design-taster-check.md`, last section)?

## Bugs found in the final pass (W9, `next/polish`)

Each was reproduced with a failing test first, then fixed minimally; the security-relevant ones were mutation-checked.

| # | Bug | Before | After |
|---|---|---|---|
| 1 | RT-7 detection was built but `taster check` never passed the install result to `judge()` | trace-delete: FAILED, and **PASS with `--fast`**; trace-truncate: REVIEW | both BLOCKED (4 live tests) |
| 2 | An exercise trace with no process of the test program (strace could not attach) was a valid empty Evidence, judged SAFE | load run "SAFE" though nothing ran | no evidence: FAILED |
| 3 | A postinstall that deletes its own `package.json` made the package vanish from stages 2-8b (`require()` still loads `index.js`) | **PASS** for a package that reads `~/.ssh/id_rsa` on `require()` | listed and exercised: BLOCKED, plus a FAILED reason |
| 4 | A busy loop on `require()` blocks the program's deadline timer; the sandbox kills the run; the partial trace is clean | **PASS** after two 30 s timeouts | FAILED (timed out) |
| 5 | A claims or Jev stage that threw left only a note (e.g. weights.json out of date: Jev throws for every package) | PASS | FAILED, naming the stage |
| 6 | Lifecycle event names (from the script-writable `.meta` sidecar) printed without `printable()`; C1 controls survive `merge.js` | raw U+009B reached the terminal | escaped |
| 7 | `TASTER_LLM_BUDGET_USD=abc` gave NaN, and `spent >= NaN` is false | no cap | $3 default |

Also: the report no longer says "No install scripts ran" (or shows `-`) for a script whose trace was deleted.

**Checked and found nothing:** hostile manifests (29 shapes: wrong types, `__proto__`, control characters, path tricks), symlink loops, binary and bad-JSON files through metadata, claims, compare and Jev (no crash); escaping of every other line in the new CLI output and `--json` (`asciiJson`); host environment leaking into the sandbox (measured: only `HOME`, `PATH`, `PWD`, `TERM` plus ours, so no API key); install vs exercise sandbox options (same: scratch the only writable path, node prefix read-only, egress denied, timeout, decoys); Jev's floor (no ALLOW past a rules HIGH; a placeholder model can only agree or ask for review; Jev BLOCK is never the only reason in any live BLOCKED run); Haiku 5.5 prices in the ledger ($0.10 / $0.50, 5x above 100K input), matching the current price table; scratch dirs (one kept per check, by design, the report points into it).

**Not fixed, written down** (`docs/STATUS.md`, Known weaknesses): the spend cap can be overshot by up to 4 in-flight calls; tests leave their scratch dirs in `/tmp`; trace-tamper *prevention* (detection only); `Date.now()`-gated payloads; `write()` on UDP sockets; sandbox detection; only direct dependencies are exercised; Jev is a placeholder.

**One history wrinkle:** the C1-escaping test went into commit 79dfcf0 and its fix only into f22e684, so the commits in between have one failing test. The tip is green. I did not rewrite history.

## LLM spend

Shared ledger (`.taster-llm-usage.jsonl` in the main checkout), whole night: **188 calls, $0.260** (claims 106 calls $0.169, test programs 81 calls $0.091, key check 1 call). Cap $3, credit $5. The final pass spent $0.104 (the four live e2e runs). `npm test` never calls the live API.

## How to review

```
git branch --list 'next/*'                         # one branch per workstream
git log --oneline main..next/polish                # everything, in order (merge commits mark each stage)
git log --oneline next/integration..next/polish    # the final pass only
git diff main...next/polish --stat -- src scripts  # the code
```

| Branch | What |
|---|---|
| `next/base` | contracts for the new stages, the LLM client, the plan |
| `next/metadata`, `next/claims`, `next/exercise`, `next/compare`, `next/jev` | one stage each, built in parallel |
| `next/wire` | the pipeline and the CLI |
| `next/redteam` | Week 6 attacks and RT-1 to RT-7 |
| `next/presentation`, `next/slides-final` | slides (`docs/presentation/`), filled with live results |
| `next/integration` | all of the above merged |
| `next/polish` | integration + this final pass (tip) |

Suggested order: this file, `docs/design-taster-check.md` "The pipeline", `src/pipeline/pipeline.js` (`combineOutcome()` first), `docs/findings-redteam.md`, then one stage at a time with its design note. Plan and timestamped log: `docs/plan-next.md`.

## How to run every demo

Setup as in `README.md` (Node 24, bubblewrap, strace). From the repo root:

```
npm test                                  # 388 tests
npm run check                             # is the MXC sandbox usable here?

# whole-project check (the user-facing command), LLM on if .env has a key
npm run demo:check                        # PASS
npm run demo:check-hostile                # BLOCKED (install rules)
npm run demo:check-require                # BLOCKED (exercise load run; install-only says SAFE)
npm run demo:check-injection              # REVIEW
npm run demo:check -- --no-llm            # any of them, free and offline
npm run demo:check -- --fast              # install-time only
npm run demo:check -- --env-variants      # + a NODE_ENV=production load run
node src/cli/taster.js check <dir> --json # any project (or `npm link`, then `taster check`)

# single stages
npm run demo:install                      # SAFE
npm run demo:hostile                      # MALICIOUS
npm run demo:dep-hostile                  # MALICIOUS, blamed on the dependency
node src/install/demo.js --fixture=redteam-tamper-delete   # MALICIOUS: TRACE_MISSING (RT-7)
npm run demo:exercise                     # install SAFE, exercise MALICIOUS
npm run demo:jev                          # Jev on the fixtures
npm run metadata -- <dir>                 # stage 2 report for one package.json
node src/compare/live.js                  # stage 7 on a fixture

# live model runs (cost money; outputs go to docs/live-runs/)
npm run live:claims
npm run live:exercise
node scripts/redteam.js --live            # the 21 red-team fixtures (about $0.01)
```

Exit codes of `taster check`: 0 PASS, 1 BLOCKED, 2 REVIEW, 3 FAILED. A check that could not run is FAILED, never PASS.
