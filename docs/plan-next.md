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
- 23:00 · base · DONE · API key verified (Haiku 5.5, $0.000032); shared Claude client + $3 cap committed (9af7b0d)
- 23:05 · W1-W5 · RUNNING · five background agents in separate worktrees: next/metadata, next/claims, next/exercise, next/compare, next/jev
- 23:06 · W8 · RUNNING · presentation draft agent on next/presentation (placeholders for results)
- W8 · DRAFT DONE · next/presentation (3 commits): slides.html (30 slides, 17 `todo-result` placeholders), explainer.md, user-flow.md, speaker-notes.md. To do at integration: fill placeholders; verify incident names on slide 2 (Nx s1ngularity, Shai-Hulud); render-check in a real browser (Edge headless on Windows) in both themes.
- W4 · DONE · next/compare (7 commits, 144/144 tests). Contract: Comparison gains `notes` (additive; tell Petr). verdict.js now exports DOWNLOADERS/RECON (no logic change; tell Petr). Two hostile-claims crashes found + fixed (regex backtracking, bad enum). Live run docs/live-runs/compare.md. `node src/compare/live.js` (no npm script yet).
- W5 · DONE · next/jev (5 commits, 147/147). 65 features, plain-JS logistic regression, Platt calibration (refuses <30 rows), thresholds ALLOW≤0.05 / BLOCK≥0.90, hard overrides (no ALLOW past any HIGH/contradiction/injection). PLACEHOLDER GUARD while weights aren't trained on real runs: Jev can only agree with rules or send to review — ADAM TO CONFIRM. Honest eval: leave-one-profile-out Brier 0.25 = no better than chance; 252/256 rows synthetic. Real bug fixed (exec_from_temp matched ~/.nvm). Weights reproducible.
- W2 · DONE · next/claims (13 commits, 151/151). Live Haiku 5.5: 22 calls, $0.0286 total, mean $0.00127 / 3.9 s per package. Injection README never fooled the model (4 runs; run 4 with self-labels hidden). Found + fixed invented absence claims (esbuild "no network at install" false contradiction) via quote+category gates. No contract changes. live:claims script.
- W1 · DONE · next/metadata (7 commits, 211/211). 635-name popular list; 0 false positives on 219 real benign names / 171 manifests; leave-one-out shows the list is what prevents FPs (33/635 would flag) → live download counts are the real fix. Bugs caught: `prebuild-install || node-gyp` flagged as pipe-to-shell; `../../sudo` bin. No contract change.
- 23:55 · W3 · DONE · next/exercise (9 commits). require-time-pkg & api-time-pkg: install SAFE → exercise MALICIOUS (template and LLM). LLM reached token-gated sync() the template missed. Injection never complied; hand-written hostile program filtered and contained. normalize gets optional ctx.defaultOrigin; verdict/report count `exercise:` origins (additive; tell Petr). Live $0.0083.
- 00:00 · integration · DONE · next/integration = base + W1..W5 + W8: 337/337 tests.
- 00:00 · W6 (next/wire) and W7 (next/redteam) · RUNNING in parallel from 9b3e56c.
- 00:05 · slides fact-check: Nx s1ngularity (Aug 26 2025, postinstall telemetry.js, 2,349 secrets) ✔; Shai-Hulud wave 1 Sep 2025, 2.0 Nov 2025 preinstall, 25k+ repos ✔. Add to deck: npm now blocks dependency install scripts by default (npm 11 approve-scripts; per Socket, npm 12 July 2026) → attackers move to require-time payloads → stage 4 is the answer. Sources: nx.dev/blog/s1ngularity-postmortem, securitylabs.datadoghq.com shai-hulud-2.0, socket.dev/glossary/shai-hulud.
- 00:20 · W6 · PAUSED · usage limit hit (resets 2:40am CT). Work saved in its worktree (branch from 9b3e56c, mid CLI rewrite). On resume: continue the SAME agent (don't restart), then W7 if it also stopped.
- 02:41 · W6, W7 · RESUMED · same agents continued after the limit reset (not restarted).
- 03:00 · W6 · DONE · next/wire (6 commits, 359/359). e2e live: mandelbrot PASS 45 s $0.024 (--no-llm 23 s); hostile BLOCKED; require-time BLOCKED (install SAFE, load run caught it); injection REVIEW (WSL2 DNS → MEDIUM). Jev guard changed: unsure placeholder follows rules (13/18 benign were REVIEW otherwise) — ADAM TO CONFIRM. Bug fixed: aliased deps' scripts invisible per-package.
- 03:30 · W7 · DONE · next/redteam merged: 21 attacks, 7 patched (RT-1..RT-7), 373/373 tests. Open: sandbox detection, date gates, trace-tamper prevention, write() DNS. ADAM/PETR TO CONFIRM: RT-1 changes meaning of 'explained' in stage 7.
- 03:35 · W9 (next/polish: red-team follow-ups + correctness review + HANDOFF doc) and W8b (next/slides-final: fill slides, render-check) · RUNNING.
- 03:50 · W8b · DONE · next/slides-final merged: 34 slides, all 17 placeholders filled from docs/live-runs, render-checked light+dark in Edge, previews in docs/presentation/previews/. If W9 wires RT-7, update slides 26/27/34 + explainer + notes.
- 04:30 · W9 · DONE · next/polish fast-forwarded into next/integration: 388/388 tests; RT-7 wired end to end; 5 fail-open bugs fixed; live e2e unchanged. Slides updated for RT-7. Total Claude API spend $0.26 (188 calls). Nothing pushed. Review start: docs/HANDOFF-overnight.md.
- 23:25 · W8 · CHECKED · headless Edge render: slides 6/9 look good. FIX: slide 6 label "installed files, read as text" and arrows overlap the SANDBOX band header; light theme not yet verified (Windows forces dark) — add `?theme=light` URL param to test.
- 04:45 · W9 · DONE · next/polish (from 6f7bddb, integration merged back in): RT-7 wired end to end (tamper fixtures BLOCKED live, were FAILED/PASS/REVIEW); `--env-variants` (NODE_ENV=production load run, off by default); 6 bugs fixed with failing-first tests (empty exercise trace judged SAFE; timed-out runs judged clean; package with deleted package.json skipped -> PASS; crashed claims/Jev stage -> silent PASS; C1 escape in details header; NaN budget = no cap). 373 -> 388 tests. Live e2e re-run: PASS/BLOCKED/BLOCKED/REVIEW unchanged, $0.104; ledger total $0.260. Handoff: docs/HANDOFF-overnight.md.
