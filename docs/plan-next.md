# Plan: finishing the TASTER pipeline (overnight build, 2026-11-28)

**Status:** working plan for an unattended build Adam requested. Everything is on LOCAL branches; nothing is pushed until Adam explicitly says so. Adam reviews, Petr is told about contract changes before anything merges.

## Ground rules for every workstream
- Branch from `next/base`. Local commits only. **No `git push`, no PRs, no publishing.**
- **Do not touch `src/eval/`** (Petr's). Do not change the existing `Evidence`/`Verdict`/`InstallResult` contracts; new stages have their own contracts (below).
- **Claude is live, offline still works.** Adam added `ANTHROPIC_API_KEY` to `.env` (gitignored; never print it). All model calls go through `src/llm/claude.js` `callJson()`: no tools, structured JSON output, a spend ledger (`.taster-llm-usage.jsonl`) with a hard **$3 cap** (credit is $5). Default model `claude-haiku-5-5` (Adam's choice; proposal says low-cost), override with `TASTER_MODEL`. Every LLM stage ALSO has a deterministic no-LLM path (`TASTER_NO_LLM=1` or no key) that works end to end. `npm test` uses canned/fake clients only, never the live API. Real runs are done by scripts (`npm run live:*`) and their actual outputs saved under `docs/live-runs/` for Adam to read.
- Key verified 22:58: one Haiku 5.5 call, 240 in / 17 out tokens, $0.000032, 1.6 s.
- **Package text is hostile** (CLAUDE.md principle 5): escape before printing; never let it steer a tool; validate LLM output against a schema; the LLM gets no tools that touch the system.
- Follow CLAUDE.md: why-comments, small commits, tests that fail for the stated reason, mutation-check security rules, fixtures are harmless simulations (RFC 5737 addresses, `.invalid` names, fake secrets).
- `npm test` must stay green (116 tests at start). Sandbox tests skip without strace.

## New contracts (on `next/base`)
| Contract | File | Producer |
|---|---|---|
| `MetadataReport` | `src/metadata/types.js` | stage 2 `checkMetadata()` |
| `Claims` | `src/claims/types.js` | stage 3 `extractClaims()` |
| `ExerciseResult` | `src/exercise/types.js` | stage 4 `exercisePackage()` |
| `Comparison` | `src/compare/types.js` | stage 7 `compareClaims()` |
| `JevResult` | `src/jev/types.js` | stage 8b `jevJudge()` |

The key alignment: claim categories `network | filesystem | process | environment` map onto `Evidence.network+dns | files | processes | (not observable)`. Absence is a statement with `polarity: 'does-not'`.

## Workstreams
| ID | Branch | What | Depends on |
|---|---|---|---|
| W1 | `next/metadata` | Stage 2: typosquat (edit distance + keyboard/homoglyph/scope tricks vs a bundled top-npm list), manifest checks. Pure functions + tests + `docs/design-metadata.md`. | base |
| W2 | `next/claims` | Stage 3: static extractor + Claude extractor (structured output, read-only file bundle, injection scanner) + `docs/design-claims.md`. | base |
| W3 | `next/exercise` | Stage 4: test-program generator (template; Claude optional) + traced exercise run in the sandbox + require()-time fixtures. `docs/design-exercise.md`. | base |
| W4 | `next/compare` | Stage 7: claims vs Evidence, contradiction/undeclared rules + `docs/design-compare.md`. | base (uses contracts only) |
| W5 | `next/jev` | Stage 8b: feature extraction, logistic model, calibration, thresholds, honest "trained on fixtures only" labeling + `docs/design-jev.md`. | base |
| W6 | `next/integration` | Wire 2-8 into `taster check` (per-package report, `--no-llm`, `--json`), merge W1-W5, end-to-end demos. | W1-W5 |
| W7 | `next/redteam` | Week-6 attacks: prompt-injecting README fixture, require()-time attack, sleep/sandbox-detect evasion, trace tampering; run them; `docs/findings-redteam.md`. | W6 |
| W8 | `next/presentation` | Slide deck (HTML, local) + explainers: end-to-end user flow, tech per stage, why it works, results, limits. `docs/presentation/`. | W6 (drafts earlier) |
| W9 | — | Final review (code-review), docs (CLAUDE.md, STATUS.md), handoff summary for Adam. | all |

## Progress log
(Updated by the orchestrator. Format: `time · workstream · state · note`.)
- 22:50 · base · DONE · contracts + plan committed on `next/base`
