# Design: stage 2, metadata and typosquat checks

**Status:** built overnight by Claude on Adam's `next/metadata` branch (2026-11-28), adopted into `main` by Petr and Claude on 2026-11-29 (step 3 of adopting Adam's `testing` branch). Reviewed line by line, mutation-checked, and measured against the registry's current manifests of the 635 popular packages (`docs/live-runs/metadata.md`, addendum).
**Code:** `src/metadata/metadata.js` (`checkMetadata`), `src/metadata/typosquat.js` (`findTyposquat`),
`src/metadata/popular.js` (the bundled list), `src/metadata/cli.js`, `src/metadata/benign-run.js`.
**Contract:** `MetadataReport` in `src/metadata/types.js`. **Not changed.**
**Tests:** `test/metadata.test.js`. **Measured false positives:** `docs/live-runs/metadata.md`.

```
npm run metadata -- <package.json or package dir> [--json]   # one report
npm run live:metadata                                        # the benign false-positive run
```

## What it is for

Stage 2 reads one parsed `package.json` (the `InstallResult.manifest`) and reports what the manifest and the
name *say* about the package, before anything is traced. It never runs package code, so it cannot see behavior.
That fixes its place in the pipeline:

- It catches attacks that live **in the manifest itself**: a `bin` that hijacks `git`, a dependency pulled from
  an attacker's URL, a name chosen to be mistaken for a popular one.
- For everything else it produces **weak signals** (an install script exists, no repository, version 0.0.1) that
  only mean something in combination with the trace. Those go to the Jev judge as features, not as verdicts.

So the severity tiers are kept deliberately low. Metadata alone reaches HIGH only when the manifest is the
attack, or when two signals together are the classic attack shape.

## The checks, their severities, and why

| Rule | Severity | Why this tier |
|---|---|---|
| `TYPOSQUAT` | **MEDIUM**, **HIGH** with an install script | A lookalike name is how a squat gets installed, but honest packages land near popular names by accident (section 5 of the live run). With an install script it is the whole attack: crossenv (2017) was a lookalike name plus a postinstall that sent the victim's npm token away, and it fired before anyone could notice the wrong name. The implicit `node-gyp rebuild` (a `binding.gyp` with no install script) counts as an install script. |
| `BIN_SHADOWS_SYSTEM_COMMAND` | **HIGH** | npm puts every dependency's `bin` in `node_modules/.bin` and **prepends** it to `PATH` for every script it runs. A dependency with a bin called `git`, `node`, `sudo` or `curl` replaces the real command inside every `npm run` and every other package's install script. No arbitrary package needs those names. The real owners are exempt by exact package name only (`npm` ships `npm`/`npx`, `corepack` ships `yarn`/`pnpm`). |
| `INSTALL_SCRIPT_SUSPICIOUS` | **MEDIUM** | The `preinstall`/`install`/`postinstall`/`prepare` text downloads (`curl`, `wget`, a URL, PowerShell `iwr`), runs inline code (`node -e/-p`, `eval`), decodes (`base64`) or pipes into a shell. These are how a second stage is pulled in or hidden. Not HIGH: some honest packages download prebuilt binaries in postinstall. The trace of the actual run decides. Each finding names the indicators it matched. |
| `DEPENDENCY_NOT_FROM_REGISTRY` | **MEDIUM** (LOW in devDependencies) | A git ref, `http(s)` URL, `file:`/`link:` path or `user/repo` shorthand bypasses the registry: no immutable version, no registry malware scanning, whatever the far end serves at install time. The 2025 "PhantomRaven" campaign hid its payload in exactly such URL dependencies. devDependencies only install when this manifest is the project itself (what `taster check` installs), hence one tier lower. |
| `DEPENDENCY_ALIAS_MASQUERADE` | **MEDIUM** (LOW in dev) | `"lodash": "npm:lodahs@4"`: the lockfile and `require('lodash')` say lodash, the code is someone else's. Only reported when the alias key is a popular name and the target is a different package; ordinary aliases (`string-width-cjs: npm:string-width@4`, used by real packages) are not. |
| `NO_REPOSITORY` | LOW | Nobody can compare the tarball with a public source, and throwaway malware usually omits it. But many honest packages and every private project omit it too (3 of 171 benign manifests did). |
| `EARLY_VERSION_WITH_INSTALL_SCRIPT` | LOW | A `0.0.x` release that runs code at install is the usual shape of a malicious first publish, and also of many honest experiments. |
| `MANY_DEPENDENCIES` | LOW | More than **100** runtime dependencies (dependencies + optional + peer). Typical packages have well under 20; lists in the hundreds are the shape of registry spam (the 2024 tea.xyz packages) and dependency bombs. Big frameworks exist, so only LOW. |
| `IMPLAUSIBLE_VERSION` | LOW | Major version >= 99 (`99.99.99`, `9000.0.0`) is the dependency-confusion pattern (Birsan, 2021): a public copy of an internal name wins resolution by having the higher version. Calendar versions (major 1990-2100) are excluded. |
| `INVALID_NAME` | LOW | The registry would refuse this name today (uppercase, spaces, over 214 characters) or there is no name. So the package did not come from a normal publish. Legacy popular names (`JSONStream`) are exempt. |
| `INSTALL_SCRIPT_DECLARED` | INFO | Install scripts are common and mostly honest (esbuild, sharp, husky). Declaring one only means "this will run code on your machine", which the dynamic stages then watch. |
| `LIFECYCLE_HOOK_DECLARED` | INFO | `prepare` and friends run for git dependencies and local checkouts, not registry installs. Noted, and their text still goes through the suspicious-text check. |
| `NO_AUTHOR`, `NO_LICENSE` | INFO | Often missing from honest small packages. Features for Jev, not alarms. |

Findings are sorted highest severity first. Every finding has `origin: 'metadata'` and evidence with the facts
behind it (e.g. `{ name, closest, technique, distance, withInstallScript }` for a squat).

## Typosquat detection

A squat works because its name looks or types like a popular one, so each check models one way a person gets
fooled. They run in this order, and the first that matches wins:

1. **Exact popular name: never a squat.** This makes the list a false-positive shield (see below).
2. **Real scope: never a squat.** Only Babel can publish under `@babel`, so a typo inside a real organization's
   scope cannot be an outsider's package. An unknown scope (`@someone/lodash`) is its owner's own namespace and
   nobody typing `lodash` lands there; it is not flagged (a known gap, below).
3. **Case variant** (`Lodash`): new npm names must be lowercase.
4. **Homoglyph** (`l0dash`, `rnongoose`, Cyrillic `lodаsh`): names compared after mapping confusable characters
   (`0`->`o`, `1`/`I`->`l`, Cyrillic and Greek lookalikes) and pairs (`rn`->`m`, `vv`->`w`). `cl`->`d` was
   considered and left out: it maps real words onto each other (`clone` -> `done`).
5. **Separator tricks** (`crossenv`, `cross_env`, `lodash-merge` for `lodash.merge`): equal once `-` `_` `.` are removed.
6. **Scope flattened into the name** (`testing-library-react`, `types-node`).
7. **Lookalike scope** (`@typess/node`, `@bable/core`, `@types-node/x`, and the real 2022
   `@typescript_eslinter/eslint`): a scope padded around, or a few edits from, a popular scope.
8. **Meaningless padding** around a popular name: prefixes `node-`, `node`, `nodejs-`, `js-`, `npm-`; suffixes `-js`,
   `.js`, `js`, `-node`, `-nodejs`, `-npm` (`jquery.js`, `noderequest`, `twilio-npm`). Words that add meaning
   (`-utils`, `-cli`, `-plugin`, `-template`, `-es`) are deliberately not on the list: `chalk-template` and
   `lodash-es` are real packages by the same authors, and most `<name>-utils` are honest.
9. **Edit distance** (Damerau-Levenshtein, optimal string alignment, so an adjacent swap is one edit), scaled by
   the popular name's length:

| Popular name length | Allowed | Why |
|---|---|---|
| 1-2 | nothing | Every swap of `ms`, `qs`, `ws`, `pg` is some other short package. |
| 3-4 | adjacent swap or doubled letter only (`jset`, `jesst`) | One free edit from `jest` lands on `test`, `nest`, `jext`: other words, not slips of the finger. |
| 5-11 | distance 1 (`mongose`, `loadsh`, `electorn`, `discordi.js`) | |
| 12+ | distance 2 | Long names have room for two slips and few legitimate neighbours. |

The 12 was set by data: it started at 9, and the leave-one-out run showed that two edits at 9-11 letters is
usually a different word in a real package family (ts-loader / css-loader / sass-loader, picomatch /
micromatch). Each boundary has a test, and each was mutation-checked (loosen or tighten the tier, confirm a
named test fails, restore; recorded in the commit messages).

The closest popular name wins; ties go to the earlier, more popular entry.

### The popular list

`src/metadata/popular.js`: 635 names, a **static snapshot** written from knowledge of the most-downloaded and
most-depended-on npm packages (2025-2026), including 61 popular scoped packages. It is not fetched and not
exactly ranked, and it will go stale. That is the trade for an offline, deterministic stage.

It does two jobs: the targets a squatter imitates, and the **false-positive shield**. Popular names are dense,
and 33 of the 635 (5%) would be flagged as squats of a neighbour if they were not on the list themselves
(react/preact, color/colors, mysql/mysql2, eslint/tslint, babel-core/@babel/core). When a legitimate package is
flagged because it is missing from the list, the documented fix is to add it, with the run that showed it as
the reason.

## Package text is hostile

Every string in the report that came from the package (name, version, script text, bin names, dependency names
and specs) is escaped by `printable()` to printable ASCII: control characters as `\xNN`, anything outside ASCII as
`\u{...}` (so a Cyrillic letter in a name is *visible* as one), and long text is cut. A test walks the whole report
of a manifest full of terminal escapes and bidi overrides and asserts every string is printable ASCII; storing raw
script text in the evidence was mutation-checked to fail it. The CLI's `--json` is ASCII-escaped again on top.
Any manifest shape is accepted without throwing (`null`, arrays, numbers, `__proto__` keys); a test covers it.

## How it feeds the Jev judge

`report.signals` are the raw facts Jev can use as features, exactly the keys of `METADATA_SHAPE.signals`:

| Signal | Meaning |
|---|---|
| `hasInstallScript`, `installScripts` | preinstall/install/postinstall declared (in npm's order), including the implicit `node-gyp rebuild` install when the caller says a `binding.gyp` is present (`opts.hasBindingGyp`; the CLI checks the directory). `prepare` is not included: it does not run on a registry install. |
| `hasRepository`, `hasAuthor`, `hasLicense` | provenance fields present (author also accepts `contributors` / `maintainers`; license also the legacy `licenses` array) |
| `typosquatOf`, `nameDistance` | the popular name it imitates and the edit distance to it; both `null` when not flagged |
| `dependencyCount` | distinct runtime dependencies: dependencies + optionalDependencies + peerDependencies (devDependencies are not installed for consumers) |
| `scoped` | the name starts with `@` |

Suggested features for W5 (not decided here): `typosquat && hasInstallScript` as one interaction feature, since
the combination is what matters; the findings' rule names as booleans. `nameDistance` is only set when a squat
was flagged; a "distance to the nearest popular name, flagged or not" feature would be easy to add if Jev wants
it, but it would be a contract change, so it is left for the W5 conversation.

## Known risks

**False positives**
- A legitimate, popular package that is **missing from the list** and sits next to a listed name gets MEDIUM
  `TYPOSQUAT` (the 5% leave-one-out number is the size of this risk). Mitigation today: add it to the list.
- Package families with a digit or a near-identical sibling (`through`/`through2`, `uglify-js`/`uglify-es`)
  are only safe because both are listed.
- `rn`->`m` maps `yarn` to `yam`, so a package literally named `yam` would be flagged. Accepted.
- `NO_REPOSITORY` fires on every private project, including `examples/mandelbrot`. It is LOW for that reason.
- The suspicious-script patterns can match honest scripts that download prebuilt binaries over HTTPS. MEDIUM, and
  the trace decides. The first version also matched `prebuild-install || node-gyp rebuild` (the most common honest
  install script) through the pipe pattern; a test caught it and the pattern now requires a single pipe.

**False negatives**
- **Anything not near the list**: squats of packages that are not in the snapshot, and brand-new popular packages.
- Two typos in a 9-11 letter name (the price of the 12-letter tier).
- `d3.js` (2017 campaign): `d3` is too short for the padding rule, which needs 4+ letters.
- A popular name copied under an unknown scope (`@evil/lodash`).
- Combinations: a homoglyph plus an edit (`rnongose`), padding plus a typo (`lodahs-js`).
- Dependency confusion with a normal-looking version: needs the registry (below).
- **Manifest-only by design**: no file contents, so a clean manifest whose `index.js` is malicious looks clean
  here. That is stages 4-5's job; the 13 of 30 drawn malicious samples with no install script are the reminder.
- Script text that is clean but runs a file that is not (`node install.js` where `install.js` downloads):
  INFO here, caught (or not) by the trace.

## Later: live registry data (not implemented, offline only today)

The registry knows things the manifest does not. Fetched on the host before the sandboxed install (read-only
metadata, no package code), they would make this stage much sharper:

- **Weekly download counts** replace the static list: compare a name against the current top N, and treat a
  name with millions of downloads as "popular itself", which removes most of the leave-one-out false positives.
  A squat typically has a tiny count next to a target with a huge one; the *ratio* is the signal.
  `findTyposquat(name, buildIndex(list))` already takes a list, so the rules do not change.
- **Publish date and version history**: first published days ago, a single version, or a long-dormant package
  that suddenly gains an install script in a new version (the account-takeover shape: ua-parser-js 2021,
  the 2025 chalk/debug compromise).
- **Maintainers**: a change of maintainer just before a release; a maintainer account with no other packages.
- **Dependency confusion**: the same name existing on a private registry (only the user's `.npmrc` knows) with a
  lower version than the public one.
- **Provenance**: npm provenance attestations (sigstore) linking a tarball to a public CI build.

All of it needs network access from the host and a cache for offline tests, and it should be its own module
(`src/metadata/registry.js`) feeding extra signals, so the offline path stays exactly as it is.
