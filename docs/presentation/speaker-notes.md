# Speaker notes

For `slides.html` (25 main slides + 5 backup). Open it in a browser, press **F11** for full screen. Keys: → / Space next, ← back, Home / End, **t** toggles light/dark (use light on a washed-out projector). `slides.html#14` jumps straight to slide 14. Print to PDF: landscape, margins "none", background graphics on.

## Suggested 10-minute split

| Block | Slides | Who | Time |
|---|---|---|---|
| Problem and idea | 1-4 | Adam | 1:30 |
| User flow and architecture | 5-6 | Adam | 1:15 |
| Stages 1, 5, 6, 8 (the built core) | 7, 11, 12, 14 | Petr | 2:00 |
| Stages 2, 3, 4, 7 (the agentic layer) | 8, 9, 10, 13 | Adam | 1:30 |
| Contracts, tech, safety, injection | 15-18 | Petr | 1:15 |
| Live demo | 19-20 | Adam (driving), Petr (narrating) | 1:30 |
| Results, limitations, roadmap, Q&A | 21-25 | Petr | 1:00 |

That is 10:00 exactly, so trim, don't add. If time is short: skip slide 15 (contracts) and talk over slide 16 in one sentence. The split follows who built what (Petr: evaluation, Verdict and the core; Adam: `taster check`, demo project, LLM stages); swap blocks if that isn't right.

**Before you start:** have a terminal open in the repo with `npm run demo:check` already run once (warm npm cache), font size large. If the live demo fails, slides 19-20 are real screenshots of the same commands: just say "here is the run from a fresh machine" and keep going.

---

## Per-slide notes

**1. Title**
- "TASTER: we taste your dependencies before you swallow them."
- One line on who we are; don't read the acronym out letter by letter.

**2. The attack runs before you read a single line**
- Walk the timeline left to right: the red box is where attacks fire, the last box is where review starts. That gap is the whole project.
- Install scripts run automatically, as you, with your keys in reach. Recent npm worms did exactly this.
- 7 dependencies became 18 packages. Nobody audits that.
- Our user: a researcher on a shared cluster, no security team.

**3. Why today's tools miss it**
- Static scanners guess from text; obfuscation wins.
- The attack hides in a dependency of a dependency: you vet what you chose.
- Land on the npm 11 card: npm now asks "approve esbuild's postinstall?" and gives you nothing to decide with. That's our opening.

**4. Our idea**
- Read the sentence slowly. Then: sandbox, trace, compare.
- "Evidence, not opinions": the LLM reads what it says; it never decides.

**5. One command before npm ci**
- `taster check && npm ci`: the `&&` is the whole UX.
- Four outcomes, four exit codes. FAILED is never a pass: we learned that from a real bug on WSL2.
- CI: a non-zero exit stops the job before `npm ci`.

**6. Eight stages, two worlds**
- Point at the three bands: host prepares, sandbox runs, host judges. Package code never runs in a blue band.
- Purple chips are the only places an LLM appears (3 and 4a). Every judge is code or a small model.
- Solid boxes are built and verified; dashed are being finished now. Say that out loud, don't let anyone assume.

**7. Stage 1: Install offline in the sandbox**
- Scripts ON on purpose: that's where attacks fire. Safe because it's sandboxed.
- Host only downloads compressed tarballs, hash-checked, never unpacked.
- Lockfile integrity: what we judged is byte-for-byte what you install.
- Rejected: prefetching with `--ignore-scripts` on the host, because it unpacks files there.

**8. Stage 2: Metadata and typosquat**
- Cheap label check: `chalkk` vs `chalk`.
- Signals, not verdicts: esbuild has an install script and is fine. These feed Jev.
- If `metadata-live` is filled in, read the example.

**9. Stage 3: Claims**
- The package tells us its story; we write it down to test it, not to believe it.
- Four categories line up with what strace can see; absence ("works offline") is a claim too.
- Safety: no tools, schema output, spend cap, offline fallback. Rejected: an agent with tools, and "LLM, is this malicious?".

**10. Stage 4: Test program and exercise run**
- 13 of 30 real malicious samples have no install script; they attack on `require()`.
- So we import the package and call it, in the same sandbox, same tracing.
- If `exercise-live` is filled in: "install-only said SAFE, the exercise run caught it."

**11. Stage 5: Tracing**
- Syscalls are ground truth: to steal a key you must `open()` it.
- The trick: npm's `--script-shell` points at our wrapper, so only scripts are filmed. 1.3x instead of 4.7-7.7x.
- Identity from npm's own variables, not guessing.

**12. Stage 6: Normalize**
- Thousands of lines become one JSON record of facts.
- Attempts count: a blocked read of your SSH key is kept.
- Fail loud: unknown origin is judged, never dropped.

**13. Stage 7: Claims vs evidence**
- Read the example: "offline" library reads AWS credentials and connects. CLAIM_CONTRADICTED.
- Lying makes it worse for the attacker. Plain code decides, not the LLM.

**14. Stage 8: Judge**
- Rules: severity tiers, no made-up scores; every finding is explainable.
- Jev: a small learned model with a calibrated confidence; unsure means manual review, not a guess.
- If `jev-eval` is filled: give the one headline number and the training-data caveat.

**15. Contracts**
- Eight written data shapes; a test fails if code and docs disagree.
- That is how two people and several parallel builders didn't break each other.

**16. Technology**
- One sentence per row, the "why" column only.
- Two runtime dependencies: a security tool should have a small attack surface.

**17. Safety model**
- Three columns: host never runs package code; sandbox has no network and nothing to steal; LLM has no tools.
- Mention one known gap ourselves (trace tampering) before someone asks.

**18. Prompt injection**
- Follow the diagram: attacker text, a model with no hands, untrusted claims, checked against syscalls the attacker can't talk to.
- Best case for the attacker is vaguer claims; the behavior rules still fire.
- Read `redteam-injection` if filled.

**19. Demo 1: PASS**
- Live: `cd examples/mandelbrot && taster check; echo $?`. Point at "node_modules is empty" first.
- esbuild's real postinstall traced and judged SAFE. Then `npm ci && npm run seahorse` for the crowd-pleaser.

**20. Demo 2: BLOCKED**
- Live: `npm run -s demo:check-hostile; echo $?`.
- The developer added a clean-looking package; the attack is in its dependency. Every finding names `taster-evil-dep`.
- Fixtures are harmless: fake secrets, a reserved IP. On WSL2 you get 5 findings, not 6 (known DNS quirk; say so if asked).

**21. Results: verified**
- Read the left table quickly; the punchline is "fresh machine, README only, 116 of 116 tests, PASS and BLOCKED as expected".
- 13 of 30 samples need stage 4: this is why the exercise run exists.
- If `eval-detection` is filled, give detection split by "has install script".

**22. Results: full pipeline**
- Only present the boxes that are filled. Anything still "RESULT PENDING" before the talk: delete the box or say "in progress" honestly.

**23. Limitations**
- Pick two: trace tampering and evasion. We wrote every weakness down in STATUS.md on purpose.
- Read `redteam-limits` if filled.

**24. Roadmap**
- Harden, reach, learn. End on the goal sentence.

**25. Questions**
- Credits: Datadog dataset, MXC, strace, bubblewrap, Claude.
- Have backups ready: 26 Docker, 27 static analysis, 28 Haiku and cost, 29 latency, 30 evasion. Press End then ← to reach them fast, or type `#26` in the URL.

## Backup slides (only if asked)

**26. Why not Docker?** No daemon, no root-equivalent group, network denied by default, same node/npm as the user. Concede that a VM is a stronger wall.
**27. Why not static analysis?** Guessing vs observing; we use static signals as features; dataset bias toward static detection.
**28. Why Haiku / cost?** Extraction, not judgment; $0.10/$0.50 per M tokens; estimate ~$0.003 per package; replace with `cost-measured`.
**29. Latency?** 0.4 s install check; 1.3x tracing; LLM calls parallelize; `latency-measured`.
**30. Evasion?** Sleep, sandbox detection, trace tampering, env reads: all on the Week-6 list; `redteam-evasion`.
