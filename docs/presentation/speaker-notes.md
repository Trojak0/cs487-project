# Speaker notes

For `slides.html` (29 main slides + 5 backup). Open it in a browser, press **F11** for full screen. Keys: → / Space next, ← back, Home / End, **t** toggles light/dark (use light on a washed-out projector). `slides.html#22` jumps straight to slide 22; `slides.html?theme=light#22` also forces the light theme (`?theme=dark` the dark one). Print to PDF: landscape, margins "none", background graphics on. Rendered previews of eight slides: `previews/`.

**Every number on the slides comes from `docs/live-runs/` or `docs/findings-redteam.md`.** Say "placeholder weights" whenever Jev comes up, and never quote a detection rate: Petr's eval runner is not built yet.

## Suggested 10-minute split

| Block | Slides | Who | Time |
|---|---|---|---|
| Problem, why now, idea | 1-5 | Adam | 2:00 |
| User flow and architecture | 6-7 | Adam | 1:00 |
| The built core: stages 1, 5, 6, 8 | 8, 12, 13, 15 | Petr | 1:30 |
| The agentic layer: stages 2, 3, 4, 7 | 9, 10, 11, 14 | Adam | 1:30 |
| Safety and prompt injection | 18-19 | Petr | 0:45 |
| Live demo and what each stage caught | 20-22 | Adam (driving), Petr (narrating) | 1:30 |
| Results: cost, red team | 25-26 | Petr | 1:15 |
| Limitations, roadmap, questions | 27-29 | Petr | 0:30 |

That is 10:00 exactly, so trim, don't add. The split follows who built what (Petr: evaluation, Verdict and the core; Adam: `taster check`, demo project, LLM stages); swap blocks if that isn't right.

**Skip list (in this order if time is short):**
1. **16 Contracts** and **17 Technology**: one sentence each ("eight tested contracts let two people and several agents build in parallel"; "two runtime dependencies, a small attack surface") or skip outright.
2. **24 Results: full pipeline**: a summary of 22, 25 and 26. Skip it in the talk; it is there for readers of the PDF.
3. **23 Results: verified**: one sentence ("fresh machine, README only, 116 of 116 tests; the eval runner is next").
4. **9 Metadata** and **13 Normalize**: one sentence each.
5. If the live demo is slow, don't wait for it: talk over slide 22 and come back to the terminal for the RESULT line.

**Before you start:** see "How to present the live demo" in `explainer.md`, section 8. Short version: terminal open in the repo, large font, `npm run demo:check` run once already (warm cache, about 45 s, should say PASS and `LLM: 14 call(s)`). If the API is down, add `-- --no-llm` to every demo command. If the sandbox fails, slides 20-22 are real outputs: say "here is the run from earlier" and keep going.

---

## Per-slide notes

**1. Title**
- "TASTER: we taste your dependencies before you swallow them."
- One line on who we are; don't read the acronym out letter by letter.

**2. The attack runs before you read a single line**
- Walk the timeline left to right: the red box is where attacks fire, the last box is where review starts. That gap is the whole project.
- Two real incidents, both from install scripts: Nx s1ngularity, August 2025, a postinstall `telemetry.js`, 2,349 secrets leaked; Shai-Hulud 2.0, November 2025, from preinstall, 25k+ GitHub repos. Sources are in the small print.
- 7 dependencies became 18 packages. Nobody audits that.

**3. Why today's tools miss it**
- Static scanners guess from text; obfuscation wins. The attack hides in a dependency of a dependency. Reputation fails when a trusted package ships one bad version.
- Land on the npm 11 card: npm now asks "approve esbuild's postinstall?" and gives you nothing to decide with.

**4. Why now**
- This is the twist. npm 11 holds dependency scripts until you approve them (it's in our own screenshot); per Socket, npm 12 closed the install-hook path in July 2026.
- Good news, but the attacker just moves: the payload runs when your code `require()`s the package. 13 of our 30 real samples already do that.
- TASTER answers both halves: stage 4 imports the package in the sandbox and catches it (live: install SAFE, then BLOCKED), and for the scripts npm asks about, we hand you the recording.

**5. Our idea**
- Read the sentence slowly. Then: sandbox, trace, compare.
- "Evidence, not opinions": the LLM reads what a package says; it never decides.

**6. One command before npm ci**
- `taster check && npm ci`: the `&&` is the whole UX.
- Four outcomes, four exit codes. FAILED is never a pass: we learned that from a real bug on WSL2.

**7. Eight stages, two worlds**
- Three bands: host prepares, sandbox runs, host judges. Package code never runs in a blue band.
- Purple chips are the only places an LLM appears (3 and 4a), and both have a no-LLM path.
- Every stage is built and has run live. Say the caveat out loud: Jev's weights are a placeholder.

**8. Stage 1: Install offline in the sandbox**
- Scripts ON on purpose: that's where attacks fire. Safe because it's sandboxed.
- Host only downloads compressed tarballs, hash-checked, never unpacked. Lockfile integrity: what we judged is byte-for-byte what you install.

**9. Stage 2: Metadata and typosquat** (one sentence if short on time)
- Cheap label check, `chalkk` vs `chalk`; signals, not verdicts.
- Live: 0 false positives on 219 real benign names. Be honest: leave-one-out flags 33 of 635 popular names, so the list is doing the work; live download counts are the fix.

**10. Stage 3: Claims**
- The package tells us its story; we write it down to test it, not to believe it. Absence ("works offline") is a claim too.
- Safety: no tools, schema output, $3 cap, offline fallback.
- Live: about a tenth of a cent and 4 s per package. The injection README never fooled it. The bug the live runs found was the model *inventing* "does-not" claims, which would have made esbuild look like a liar; fixed with quote and category gates.

**11. Stage 4: Exercise runs**
- 13 of 30 real samples have no install script; they attack on `require()`.
- Three runs per direct dependency: load, template API, LLM API. A load run counts like an install script; an API run decides only when MALICIOUS, because esbuild's `serve()` really does open a socket.
- Live: require-time fixture, install SAFE, exercise MALICIOUS in 1.6 s. The LLM program is the one that reached the token-gated `sync()`.

**12. Stage 5: Tracing**
- Syscalls are ground truth: to steal a key you must `open()` it.
- npm's `--script-shell` points at our wrapper, so only scripts are filmed: 1.3x instead of 4.7-7.7x. Identity from npm's own variables.

**13. Stage 6: Normalize** (one sentence if short on time)
- Thousands of lines become one JSON record. Attempts count. Unknown origin is judged, never dropped.

**14. Stage 7: Claims vs evidence**
- "Says offline, then connects" is a HIGH contradiction. Lying makes it worse for the attacker. Plain code decides.
- Credential access can never be excused by any claim.

**15. Stage 8: Judge**
- Rules: severity tiers, every finding explainable, and they are the floor nothing can lower.
- Jev: logistic regression with a confidence; unsure means a person looks.
- Read the honest box: trained mostly on synthetic rows, leave-one-profile-out Brier 0.25, which is chance. So it may only agree with the rules or ask for review. That's principle 7: no scores until there is data.

**16. Contracts** (skip or one sentence)
- Eight written data shapes; a test fails if code and docs disagree. That's how two people and several parallel builders didn't break each other.

**17. Technology** (skip or one sentence)
- The "why" column only. Two runtime dependencies.

**18. Safety model**
- Host never runs package code; sandbox has no network and nothing to steal; LLM has no tools.
- Mention trace tampering yourself before someone asks (it's on slide 26).

**19. Prompt injection**
- Follow the diagram: attacker text, a model with no hands, untrusted claims, checked against syscalls nobody can talk to.
- Then the red-team box: nine variants, never fooled while it could see the code, and the attacker never got better than SUSPICIOUS because the exercise run saw the beacon. The bug was ours (RT-1).

**20. Demo 1: PASS** (live)
- `npm run -s demo:check; echo "exit $?"`. While it runs, narrate the stage lines.
- The screenshot is the install-only run on a fresh machine (0.4 s); live with every stage it is about 45 s.
- Optional crowd-pleaser after it: `cd examples/mandelbrot && npm ci && npm run seahorse`.

**21. Demo 2: BLOCKED**
- Live: `npm run -s demo:check-hostile; echo "exit $?"` (or just show the screenshot and move to 22).
- The attack is in a dependency the developer never chose; every finding names `taster-evil-dep`. Fixtures are harmless: fake secrets, a reserved IP. 5 findings on WSL2, not 6 (DNS quirk; say so if asked).

**22. What each stage caught**
- The slide to land. Four projects, four answers, each from a different stage: PASS; BLOCKED by install rules; BLOCKED by stage 4 while the install verdict said SAFE; REVIEW from stage 7 because the README lied.
- If there is time for one more live run, make it `npm run -s demo:check-require; echo "exit $?"`: point at the "Install-time rules verdict ... SAFE" line, then at the RESULT.
- Why REVIEW and not BLOCKED for the README: on WSL2 the request shows only as a failed DNS connect (MEDIUM); the two HIGH compare findings ask for a person.

**23. Results: verified** (one sentence)
- Fresh Ubuntu, README only, 116 of 116 tests. The orange box: the eval runner over 30 Datadog samples plus a benign half is next; no detection rate yet, and we say so.

**24. Results: full pipeline** (skip in the talk)
- Summary for the PDF. If asked: every number is on 22, 25 or 26.

**25. Cost and latency**
- Cents per project: $0.0235 for the whole Mandelbrot check, about half our estimate; $0 with `--no-llm`.
- 45 s, and the bar shows where it goes: watching the code run (3 sandbox runs per direct dependency). LLM calls overlap. Next: run them in parallel.

**26. We attacked our own tool**
- Read the headline: claims can be lied about; behavior can't.
- 21 attacks. Seven patched with tests (name RT-1 and RT-5: the model *chose* not to call the malicious function, so the template sweep now runs after it). Six resisted; the fake audit backfired into a contradiction.
- Open, honestly: sandbox detection and date gates (nothing observed, nothing to judge), and trace tampering is detected (BLOCKED in `taster check`) but not yet prevented.

**27. Limitations**
- Pick two: trace tampering and evasion. Every weakness is written down in `docs/STATUS.md` on purpose.

**28. Roadmap**
- Harden, reach, learn. End on the goal sentence.

**29. Questions**
- Credits: Datadog dataset, MXC, strace, bubblewrap, Claude.
- Backups: 30 Docker, 31 static analysis, 32 Haiku and cost, 33 latency, 34 evasion. Press End then ← to reach them, or type `#30` in the URL.

## Backup slides (only if asked)

**30. Why not Docker?** No daemon, no root-equivalent group, network denied by default, same node/npm as the user. Concede that a VM is a stronger wall.
**31. Why not static analysis?** Guessing vs observing; we use static signals as features; dataset bias toward static detection.
**32. Why Haiku / cost?** Extraction, not judgment; $0.10/$0.50 per M tokens; measured $0.00127 per package and $0.0235 per project, against an estimate of $0.003 and $0.05.
**33. Latency?** Default 45.3 s, `--no-llm` 22.9 s, per stage in the box; exercise runs dominate.
**34. Evasion?** Install-time sleep caught; delayed `require()` timers caught after RT-4; `Date.now()` check and sandbox detection open; trace deletion now detected (RT-7, not yet in `taster check`).
