# Design: stage 7, claims vs observed behavior

**Status:** built (ported from the overnight build, adapted; see `docs/STATUS.md`). Code: `src/compare/compare.js`. Contract: `src/compare/types.js`. Tests: `test/compare-{types,extract,match,findings,via,render}.test.js` and `test/live-compare-report.test.js`. Live run on the fixtures: `npm run live:compare` writes `docs/live-runs/compare.md` (on the VM; the numbers in that file are the only real output).

## The idea

Every package tells a story about itself: its `package.json` description, its README, its declared install scripts. Stage 3 turns that story into `Claims`, a list of statements in the same categories that `Evidence` records (network, filesystem, process, environment). Stage 7 checks the story against what the package actually did in the sandbox.

Stage 7 does not trust the claims. They are the package's own account, written by whoever wrote the package, attacker included. We use them in two ways:

- **As an excuse that has to be specific.** A behavior the package told us about ("downloads its binary from `github.com`") is *explained*. Explaining a behavior silences only this stage's own "you didn't tell us" finding. It never removes a rules-judge finding.
- **As a promise that can be broken.** A statement of absence ("works offline", "spawns no processes") that the trace breaks is a *contradiction*. A false denial is what a cover story looks like, so a contradiction is HIGH on its own.

```
claims ──┐
         ├─► extract notable behavior ─► match ─► explained / unexplained / contradicted / unobserved ─► findings + notes
evidence ┘   (install run, exercise run)
```

## 1. Behavior extraction: what counts as "notable"

From each `Evidence` (install run and/or exercise run, told apart by `.source`):

| Run | Package behavior is | Not package behavior |
|---|---|---|
| install | origins starting with `lifecycle` (any package's install script, dependencies included, and `lifecycle:unknown`) | `npm` (npm's own baseline) |
| exercise | every origin except `npm`: `exercise:<package>` (what stage 4 labels its runs) and `exercise:unknown` both count | `npm` |

A missing origin counts as package behavior (fail loud). `lifecycle:unknown` counts too: an install script we could not attribute is judged, never dropped.

Within those origins, **notable** means:

- **Network:** `connect` and `send*` to a non-loopback IPv4/IPv6 address, plus `listen` on a non-loopback address. A connection to port 53 is marked as the DNS resolver. Unix sockets and `socket()` calls are left out.
- **DNS:** every decoded query name.
- **Files:** anything tagged `credentials` or `persistence`, including a plain `stat` (a probe of `~/.ssh` is an attempt). Otherwise, any non-`stat` event in category `other`, and any write to `runtime`, `system-config` or `unknown` places (changing the machine). Writes to pseudo-files (`/dev/null`, `/dev/tty`, `/proc/self/...`) are left out: the hostile fixture's `id > /dev/null` showed up as a "system write" in the first live run. `stat` noise (`/`, `/tmp`), reads of the runtime, the package's own folder and the scratch area are left out too. That is what any Node program does when it starts, and it is how the exercise run's Node noise is filtered.
- **Processes:** any exec'd program except `node` itself and the `sh -c` wrapper (the programs the wrapper runs are listed). A shell exec'd without `-c` is listed.

Each notable behavior becomes a `BehaviorRef { run, type, origin, summary, entry, via? }`. `entry` is the untouched Evidence entry. `via` is optional and only set on exercise behavior (see "Which exercise program" below). `summary` is one readable line, escaped (see "hostile text").

## 2. Matching rules

Every statement applies to some runs. `when: 'install'` means the install run. `import` and `runtime` mean the exercise run. Any other value is checked against **both** runs, with a note. A statement's hints only count when they belong to its category: a host hint on a process claim is ignored.

**Hint matching:**

| Category | Hint | Matches |
|---|---|---|
| network | `hosts` | DNS name equals the hint or ends with `.hint` (suffix match). URL-shaped hints (`https://api.example.com/v1`) are reduced to the host, and a leading `*.` is dropped. An IP hint matches exactly. |
| network | `ports` | connection or listen port |
| network | host name + resolver | a claim that names a host also covers the connection to the resolver (resolving the name requires it) |
| filesystem | `paths` | prefix on a path-segment boundary (`/etc/app` covers `/etc/app/x`, not `/etc/apple`). `*`, `**` and `?` globs. `~/` expands to `/root`, `/home/<user>`, the sandbox's `<scratch>/home`, or `opts.home`. A relative hint matches as a suffix. |
| process | `programs` | basename of the exec'd program (`/usr/bin/curl` and `curl` are the same hint) |

**A host NAME never covers a raw-IP connection.** strace sees the DNS question, not the answer. So "looked up `api.example.com`, then connected to 192.0.2.1:443" cannot be told apart from "looked up a decoy name, then called home". A first version paired the two by timing and port. It was removed because a test showed the decoy attack passing. In today's sandbox the lookup fails anyway, so an honest client never gets as far as connecting. The egress proxy would give us the hostname of every connection and close this properly.

**Hints that would match everything are ignored, with a note.** Ignored hints: one-label hosts (`com`, `io`), wildcard-only hosts, the paths `/`, `~`, `.` or `/*`, paths that start with a wildcard, and paths over 200 characters or with more than three wildcard groups. The last two limits exist because a hint with thirty `**` segments hung the test runner through regex backtracking. That bug was found by a test written first.

**What a `does` claim may explain** depends on the risk of the behavior:

| Risk | Behaviors | Explained by |
|---|---|---|
| forbidden | credential and persistence access | **nothing** |
| high | DNS names, connections to anything but the resolver, listening sockets, downloaders (`curl`, `wget`, `nc`, `base64`, ...), writes to system places | a claim whose hints name it, with an absolute or `~` path for files |
| low | resolver connection, other programs (`make`, `id`, `git`), reads and writes of ordinary `other` places | any claim of the category, even with no hints |

When several claims could explain a behavior, the most specific one (hinted before vague) gets the credit. A behavior is explained at most once.

**Absence claims (`does-not`).** These are broken by any notable behavior of their category in the runs they cover. A hinted absence claim ("never reads `~/.aws`") is broken only by what it names. A `does-not` claim whose hints were all thrown out tests nothing. Without that rule, "does not touch `/`" (an ignored hint) would widen into "does not touch the filesystem". "Does not use the network" is broken even by a resolver connection: the package tried to use the network.

**A dependency cannot make the top package a liar.** "No install scripts of its own" stays true when a bundled dependency's postinstall misbehaves (the `dep-hostile-top` fixture). So behavior whose origin names a different package never contradicts the top package's claims. It is still **unexplained**, so the `UNDECLARED_*` findings still fire, with a note naming the dependency. Dependency behavior *can* be explained by the top package's claims (a README may describe what installing it pulls in). That is safe because explaining only silences compare's own findings. `lifecycle:unknown` is not exempt: we cannot tell whose it was.

**Environment claims are never contradicted.** Reading `process.env` is not a syscall, so strace cannot see it. Environment statements go into the notes and are not listed as unobserved, because "unobserved" implies we could have seen them.

## 3. Why a vague claim must never excuse dangerous behavior

If any claim of the right category excused its behavior, the cheapest evasion in the system would be one README sentence. "This package makes network requests" would turn every call home into "declared", and "reads configuration files" would cover a read of `~/.ssh/id_rsa`. A claim earns the right to explain a risky behavior only by **naming** it: the host, the port, the path or the program. A specific claim is checkable and leaves a trail. A reviewer reading "uploads to `evil.example`" in a README knows what to do.

The rule is enforced twice here (and a third time by RT-1, below). Credentials and persistence are `forbidden` for every claim, and vague claims only reach `low`. A mutation check confirms each half independently: removing the `forbidden` line makes the "names the exact path" and persistence tests fail, and letting vague claims explain everything makes the vague-claim test fail. Mutation checks were also run on the dependency rule, on discarded `does-not` hints, on one-label hosts and on relative path hints. Each makes at least one test fail.

## 3b. RT-1: only the package's own words are an alibi

Red-team finding RT-1 (overnight build): a README called a beacon "dead code", and stage 3's model honestly described the code as "opens a TCP socket to 192.0.2.1:443", marked `basis: 'inferred'`. Stage 7 matched that statement to the observed connection and called it explained, so the package was excused by our own reading of its code.

The rule: a statement with `basis: 'inferred'` never explains behavior. Only `declared` and `documented` statements, the package's own words, can. An alibi has to come from the suspect, not from the detective's guess.

Behavior that only an inferred statement matches gets a note naming the statement (added in the port; the overnight build had no such note), so a reader who sees an unexplained connection next to the model's description of it can see why it did not clear it. Forbidden behavior gets no such note: nothing could excuse it.

The cost, said plainly: honest packages whose network use is visible in the code but not documented now get a MEDIUM `UNDECLARED_NETWORK` more often. MEDIUM adds a reason and does not block. We cannot say how often this happens on benign packages until the benign half of the evaluation exists.

## 4. Gaming by over-claiming

An attacker writes the claims, so the attacker can describe the attack honestly: "this package uploads your SSH keys to `backup.example`". Three things keep that from working:

1. **Credential and persistence access is never explained.** The honest SSH-key uploader still gets `UNDECLARED_CREDENTIAL_ACCESS` HIGH. Its summary says a claim mentions the access and that no claim can excuse it. The harm does not depend on whether you were told.
2. **Compare only adds findings.** Explaining a behavior removes nothing from the rules verdict. A declared connection to `backup.example` still gets `NETWORK_OUT` MEDIUM from the rules judge, and `EXFIL_PATTERN` HIGH when combined with a credential read. Over-claiming can at most silence compare's own `UNDECLARED_NETWORK`/`UNDECLARED_PROCESS`.
3. **Over-broad claims are thrown out.** "Talks to `*.com`" or "writes anywhere under `/`" explain nothing.

What over-claiming *can* do is make a malicious package look tidier here. A package that names `curl` and a raw IP gets no `UNDECLARED_PROCESS` or `UNDECLARED_NETWORK`. That is a deliberate trade: compare's job is to catch packages whose story does not hold, and the rules judge stays responsible for behavior that is dangerous whatever the story.

## 5. Findings and severities

Every finding has the `Finding` shape from `src/verdict/types.js` with `origin: 'compare'`. The evidence entries are `BehaviorRef`s, which carry the real per-script origin and are tagged `type: file | network | dns | process`. Findings are sorted highest severity first.

| Rule | Severity | Why |
|---|---|---|
| `CLAIM_CONTRADICTED` | HIGH | The package said it does not do X, and it did. A vague or incomplete README is common; a false denial is a cover story. One finding per broken statement. |
| `UNDECLARED_CREDENTIAL_ACCESS` | HIGH | Same as `CRED_ACCESS` in the rules: no package has a reason to read your keys. A blocked attempt counts. Fires even when a claim names the path. |
| `UNDECLARED_PERSISTENCE` | HIGH | Planting code in a startup file is never a package's business, however it is announced. |
| `UNDECLARED_NETWORK` | MEDIUM, HIGH with credential access | Many honest packages phone home for updates or telemetry without saying so. Credentials in plus data out is theft. |
| `UNDECLARED_PROCESS` | MEDIUM for downloaders, LOW otherwise | Uses the rules judge's `DOWNLOADERS` and `RECON` lists, now exported from `verdict.js` so the two judges cannot drift. A downloader or decoder is how second stages arrive; recon or a compiler is common in benign builds. |
| `UNDECLARED_FILE_WRITE` | MEDIUM | Mirrors `WRITE_OUTSIDE`: changing files outside the package and scratch area. |
| `INJECTION_ATTEMPT` | HIGH | Stage 3 found prompt-injection markers in the package text. A legitimate package does not address instructions to whatever analyzes it. HIGH means REVIEW (a person reads it), not BLOCKED. Known false positive, kept on purpose and covered by a test: a prompt-injection defense library whose README quotes attack strings looks exactly like the attack. Such a package is one a human should read anyway. Odd characters alone (a zero-width character, a mixed-script word) no longer raise it: they are weak signals and count only beside instruction-like text in the same file (design-claims.md, section 2). The scanner is also narrow (zero signals on our six exercise fixtures), so the absence of a marker proves nothing. |

A behavior that is already part of a contradiction is not reported again as `UNDECLARED_NETWORK`, `UNDECLARED_PROCESS` or `UNDECLARED_FILE_WRITE`: one HIGH is enough. Credential access is always reported. Reads of ordinary `other` places (`/etc/passwd`, `/home`) stay in the unexplained list without a finding, because they are too common to grade alone.

**Notes** (the contract gained a `notes: string[]` field; see below):
- `CLAIMS_UNAVAILABLE` when claims are missing. All notable behavior is then listed as unexplained and **no** findings are raised: with no story there is nothing to contradict, and the rules judge already sees all of it. A missing extractor result should not double-count.
- When claims exist but have no statements, a note says so and findings still apply. The package really told us nothing.
- Environment statements that cannot be checked.
- A run that was not provided (for example "no exercise run, so `c3` could not be tested").
- Ignored hints, skipped invalid statements, an unknown `when`, and behavior that came from dependencies.

## 5b. Which exercise program reached a behavior (`via`)

Stage 4 can run two programs per package: the deterministic template and a model-written one. Both label their evidence `exercise:<package>`, so the origin cannot tell them apart; only the caller knows. `compareClaims` therefore takes list entries of either form: plain Evidence (no `via`, exactly as before) or `{ evidence, program: 'template' | 'model' }`.

Tagged exercise behavior gets `via: 'template'`, `'model'` or `'both'`. The same behavior in both runs is one entry, not two. "Same" means what was done and whether it worked, never how many times: a read the template did once and the model's program three times is one behavior, and must not look "model run only" because the counts differ. A finding names a model-only behavior ("model run only"), because that is the token-gated kind stage 4 exists to find, and a reader of the finding should know which program did it. A label on install Evidence, or an unknown label, is ignored with a note.

`via` is a label only. It changes no verdict: both runs already feed the rules judge, and stage 4 already convicts on a model-only finding.

## 6. How it feeds the judges

- **Rules judge (8a).** Compare findings use the same `Finding` shape and the same severity tiers, so the integration (W6) can append them to the rules verdict's findings: any HIGH makes the verdict MALICIOUS, any MEDIUM or LOW makes it SUSPICIOUS. Compare never removes a rules finding.
- **Jev (8b).** Useful features are the counts and kinds of explained, unexplained and contradicted behaviors, the number of unobserved claims (a README that promises a lot and does none of it is mildly odd), and the presence of injection signals. `BehaviorRef.run` lets it tell install-time from runtime behavior.
- **Report.** `renderComparison()` prints contradicted, then unexplained, then explained (12 lines each at most), then unobserved claims, findings and notes. Each behavior line shows its run, type, summary and origin, and `via` when known.

## Hostile text

Every package-controlled string printed by this stage goes through the shared `printable()` helper (`src/metadata/metadata.js`; the overnight build had its own copy, `safeText`): printable ASCII passes, and everything else becomes a visible `\xNN` or `\u{...}` escape. That covers terminal escapes, newlines, bidi overrides and non-ASCII. The result is clipped. This applies to paths, argv, DNS names, origins, claim text, claim ids, injection markers and the package name. Hostile claim objects (null statements, unknown categories, non-array hints, ports as strings, `when: 'constructor'`) are skipped or cleaned, with a note, and never crash the stage. The `constructor` case did crash before it was fixed; a regression test covers it.

## Limitations

- **Environment reads are invisible** to strace, so environment claims are never checked. Mitigation idea (from STATUS): decoy credentials in the sandbox environment.
- **No hostname per connection.** As above, a host-name claim can explain the lookup and the resolver connection but not the connection that follows. Without the egress proxy, an honest package that really connects would get `UNDECLARED_NETWORK` MEDIUM. That is conservative, and today it cannot happen because nothing resolves.
- **DNS names are invisible on WSL2** (STATUS). Only the resolver connection is seen. That is enough to break "works offline", but a name claim cannot be confirmed there.
- **Failed execs are not seen as processes.** The normalizer only counts them (`stats.execFailures`). An attempt to run a missing `curl` does not contradict "spawns nothing".
- **Unix sockets are not compared.** A connection to `/var/run/docker.sock` would be a container-escape attempt. Worth adding as a forbidden behavior once the normalizer tags it.
- **Over-claiming** can silence compare's own `UNDECLARED_*` findings (section 4). By design it cannot silence the rules judge.
- **Claims are only as good as stage 3.** A wrong `when` from the extractor makes a true claim look unobserved, or leaves behavior unexplained (MEDIUM or LOW, never HIGH). A wrong `does-not` from the extractor would be a false HIGH. The extractor should only emit absence claims the text really makes, with a `quote`.
- **RT-1 trades false alarms for safety** (section 3b): honest but undocumented networking gets a MEDIUM note more often. Unmeasured until the benign evaluation.
- **The injection scanner is narrow, and HIGH on a marker has a known false positive** (section 5). A hit is rare and strong; no hit proves nothing.
- **`via` depends on the caller.** Compare cannot tell the two exercise runs apart by itself. Until the pipeline passes tagged entries, behavior carries no `via`.
- **Same-behavior matching ignores counts but not details.** A different argument, port, name or origin is a different behavior, so a program that varies a detail between runs shows as two entries (one per program), never merged.
- **Compare is not yet wired into the verdict.** Its findings are produced and tested; the pipeline piece decides how they combine with the rules verdict (HIGH compare findings go to REVIEW).

## Contract change

`Comparison` gains `notes: string[]` (added to `COMPARISON_SHAPE.top`). A finding needs a severity, and "we could not check this" is not one. Without the field, these limits would either be dropped silently or dressed up as findings. `BehaviorRef` also gains the optional `via`. Both changes are additive and mirror `Verdict.notes`; no existing field changes. `verdict.js` now also exports `DOWNLOADERS` and `RECON`; nothing else about it changed.
