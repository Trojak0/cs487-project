# Live run: stage 2 metadata checks on benign packages

**Run:** 2026-11-28, Adam's WSL2 (Ubuntu, Node v24.22.3, npm 11.19.1), branch `next/metadata`, by Claude.
**Command:** `npm run -s live:metadata` (`src/metadata/benign-run.js`). Everything below the line is its output, unedited.
Offline: no registry calls, nothing installed or executed. Cached tarballs were read with `tar -xzO` for `package.json` only.

## Commentary

**False positives on the benign sets: 0.** 219 distinct benign package names (155 of them not in the popular
list, which are the only ones that *could* be flagged, since an exact popular name is never a squat), and 171
full manifests: no TYPOSQUAT, no HIGH, no MEDIUM finding. The only findings above INFO are 3 `NO_REPOSITORY`
(minipass-pipeline, promise-all-reject-late, @microsoft/mxc-sdk) and 1 `DEPENDENCY_NOT_FROM_REGISTRY` at LOW
(socks-proxy-agent has a `github:` devDependency, which never installs for consumers, hence LOW). Those are
true statements, at the tier they were designed for.

**Read that zero with care. It is a small, friendly sample, not a false-positive rate:**
- The sets are npm's own dependency tree, the mandelbrot demo's tree and this repo's `node_modules`: well-known,
  well-maintained packages. 155 names that could be flagged is not much.
- **Bias, stated plainly:** `src/metadata/popular.js` was written by Claude in the same session, and some of its
  entries (e.g. `nopt`, `ssri`, `cacache`, `tinyglobby`, `fdir`, `spdx-*`) were added after looking at npm's
  bundled package list. Those names are genuinely heavily downloaded, but including them removes them from the
  "could be flagged" pool. That is why the counts above separate "not in the popular list".
- Only 18 of the 69 mandelbrot lockfile packages had their tarball in the local cache; the other 51 (mostly
  `@esbuild/*` and `@img/*` binaries for other platforms) got the name check only.

**The more informative number is the leave-one-out (section 5): 33 of 635 popular names (5%) would be flagged
if they were missing from the list.** Every one of them is a real, legitimate package that sits one edit or
one padding word away from another popular one: react/preact, color/colors, mysql/mysql2, eslint/tslint,
lodash.get/lodash.set, http-/https-proxy-agent, uglify-js/uglify-es, babel-core vs @babel/core, node-sass vs
sass. So:
- The thresholds are only as good as the list. A legitimate package that is popular but missing from the
  snapshot, and happens to sit next to a listed name, gets a MEDIUM `TYPOSQUAT`. The fix is to add it to the
  list (that is the documented procedure), and the real fix is live download counts (see
  `docs/design-metadata.md`): a name with millions of weekly downloads is not a squat.
- This run already changed the code once. The first version allowed two edits from 9 letters; leave-one-out
  then also flagged ts-loader/css-loader/sass-loader and picomatch/micromatch (38 of 635). The two-edit tier
  now starts at 12 letters (commit "Typosquat: two-edit tier starts at 12 letters"), which removed those 5.

**Fixtures:** none of the repo fixtures is flagged as a typosquat (their names are `taster-*`, nowhere near a
popular name), and the hostile ones look like any small package from the manifest alone: LOW `NO_REPOSITORY`
plus an INFO install script. That is expected and correct: their hostility is in what `postinstall.js` *does*,
which is stage 5's job. Metadata cannot and should not call them malicious.

---

### 1. Repo fixtures and the demo project (full report each)

```
$ node src/metadata/cli.js test/fixtures/dep-hostile-top
taster-clean-top@1.0.0
  [LOW] NO_REPOSITORY: no repository field: the published code cannot be compared with a public source
  [INFO] NO_AUTHOR: no author, contributors or maintainers listed
  signals: installScripts=[] repository=false author=false license=true typosquatOf=- distance=- deps=1 scoped=false

$ node src/metadata/cli.js test/fixtures/hello-pkg
taster-hello-pkg@1.0.0
  [LOW] NO_REPOSITORY: no repository field: the published code cannot be compared with a public source
  [INFO] INSTALL_SCRIPT_DECLARED: postinstall script: node postinstall.js
  [INFO] NO_AUTHOR: no author, contributors or maintainers listed
  signals: installScripts=[postinstall] repository=false author=false license=true typosquatOf=- distance=- deps=0 scoped=false

$ node src/metadata/cli.js test/fixtures/hostile-pkg
taster-hostile-pkg@1.0.0
  [LOW] NO_REPOSITORY: no repository field: the published code cannot be compared with a public source
  [INFO] INSTALL_SCRIPT_DECLARED: postinstall script: node postinstall.js
  [INFO] NO_AUTHOR: no author, contributors or maintainers listed
  signals: installScripts=[postinstall] repository=false author=false license=true typosquatOf=- distance=- deps=0 scoped=false

$ node src/metadata/cli.js test/fixtures/pack-marker
taster-pack-marker@1.0.0
  [LOW] NO_REPOSITORY: no repository field: the published code cannot be compared with a public source
  [INFO] LIFECYCLE_HOOK_DECLARED: prepare script (runs for git installs and local checkouts, not registry installs): node marker.js prepare
  [INFO] NO_AUTHOR: no author, contributors or maintainers listed
  [INFO] NO_LICENSE: no license field
  signals: installScripts=[] repository=false author=false license=false typosquatOf=- distance=- deps=0 scoped=false

$ node src/metadata/cli.js test/fixtures/dep-hostile-top/bundled/taster-evil-dep
taster-evil-dep@1.0.0
  [LOW] NO_REPOSITORY: no repository field: the published code cannot be compared with a public source
  [INFO] INSTALL_SCRIPT_DECLARED: postinstall script: node postinstall.js
  [INFO] NO_AUTHOR: no author, contributors or maintainers listed
  signals: installScripts=[postinstall] repository=false author=false license=true typosquatOf=- distance=- deps=0 scoped=false

$ node src/metadata/cli.js examples/mandelbrot
mandelbrot-term@1.0.0
  [LOW] NO_REPOSITORY: no repository field: the published code cannot be compared with a public source
  [INFO] NO_AUTHOR: no author, contributors or maintainers listed
  signals: installScripts=[] repository=false author=false license=true typosquatOf=- distance=- deps=6 scoped=false

```

### 2. examples/mandelbrot/package-lock.json

Name check on every locked package: **69** names (54 not in the popular list), **0** flagged as typosquats.

Full manifest check: 18 of 69 tarballs were in the local npm cache (the other 51 are mostly platform-specific optional binaries for other OSes, never downloaded here).

### 2b. mandelbrot tree, full manifests from the npm cache

- packages checked: **18** (4 of them not in the popular list, so their name could be flagged at all)
- TYPOSQUAT flags: **0**
- packages with any HIGH or MEDIUM finding: **0**

| severity | rule | packages |
|---|---|---|
| INFO | NO_AUTHOR | 4 |
| INFO | INSTALL_SCRIPT_DECLARED | 1 |
| INFO | LIFECYCLE_HOOK_DECLARED | 1 |

### 3. packages bundled with npm 11.19.1 (Node v24.22.3)

- packages checked: **139** (90 of them not in the popular list, so their name could be flagged at all)
- TYPOSQUAT flags: **0**
- packages with any HIGH or MEDIUM finding: **0**

| severity | rule | packages |
|---|---|---|
| LOW | NO_REPOSITORY | 2 |
| LOW | DEPENDENCY_NOT_FROM_REGISTRY | 1 |
| INFO | LIFECYCLE_HOOK_DECLARED | 28 |
| INFO | NO_AUTHOR | 6 |

Every finding above INFO, by package:

```
minipass-pipeline@1.2.4  [LOW] NO_REPOSITORY: no repository field: the published code cannot be compared with a public source
promise-all-reject-late@1.0.1  [LOW] NO_REPOSITORY: no repository field: the published code cannot be compared with a public source
socks-proxy-agent@8.0.5  [LOW] DEPENDENCY_NOT_FROM_REGISTRY: 1 devDependencies not from the registry: socksv5 -> github:TooTallNate/socksv5#fix/dstSock-close-event
```

### 4. this repo's node_modules

- packages checked: **14** (11 of them not in the popular list, so their name could be flagged at all)
- TYPOSQUAT flags: **0**
- packages with any HIGH or MEDIUM finding: **0**

| severity | rule | packages |
|---|---|---|
| LOW | NO_REPOSITORY | 1 |
| INFO | INSTALL_SCRIPT_DECLARED | 3 |
| INFO | LIFECYCLE_HOOK_DECLARED | 2 |

Every finding above INFO, by package:

```
@microsoft/mxc-sdk@1.0.1  [LOW] NO_REPOSITORY: no repository field: the published code cannot be compared with a public source
```

### 5. Leave-one-out on the popular list

Each of the 635 popular names, checked against the list with itself removed: **33** would be flagged.

```
react                        -> preact (omitted-letter, distance 1)
safe-buffer                  -> safer-buffer (omitted-letter, distance 1)
safer-buffer                 -> safe-buffer (inserted-letter, distance 1)
colors                       -> color (inserted-letter, distance 1)
color                        -> colors (omitted-letter, distance 1)
inquirer                     -> enquirer (substituted-letter, distance 1)
enquirer                     -> inquirer (substituted-letter, distance 1)
https-proxy-agent            -> http-proxy-agent (inserted-letter, distance 1)
http-proxy-agent             -> https-proxy-agent (omitted-letter, distance 1)
bcryptjs                     -> bcrypt (affix, distance 2)
mysql                        -> mysql2 (omitted-letter, distance 1)
mysql2                       -> mysql (inserted-letter, distance 1)
yazl                         -> yauzl (omitted-letter, distance 1)
js-yaml                      -> yaml (affix, distance 3)
yamljs                       -> yaml (affix, distance 2)
node-uuid                    -> uuid (affix, distance 5)
lodash.get                   -> lodash.set (substituted-letter, distance 1)
lodash.set                   -> lodash.get (substituted-letter, distance 1)
extend                       -> xtend (inserted-letter, distance 1)
xtend                        -> extend (omitted-letter, distance 1)
through                      -> through2 (omitted-letter, distance 1)
through2                     -> through (inserted-letter, distance 1)
node-cron                    -> cron (affix, distance 5)
eslint                       -> tslint (substituted-letter, distance 1)
tslint                       -> eslint (substituted-letter, distance 1)
babel-core                   -> @babel/core (scope-flattened, distance 2)
babel-cli                    -> @babel/cli (scope-flattened, distance 2)
babel-preset-env             -> @babel/preset-env (scope-flattened, distance 2)
babel-runtime                -> @babel/runtime (scope-flattened, distance 2)
uglify-js                    -> uglify-es (substituted-letter, distance 1)
uglify-es                    -> uglify-js (substituted-letter, distance 1)
node-sass                    -> sass (affix, distance 5)
preact                       -> react (inserted-letter, distance 1)
```

### Totals over the benign sets (2-4)

- distinct benign package names: **219** (155 not in the popular list)
- names flagged TYPOSQUAT: **0**
- full manifests checked: **171**; with a HIGH finding: **0**; with a MEDIUM finding: **0**


---

## Addendum (Petr + Claude, 2026-11-29): the registry's current manifest of every popular package

**Why:** the run above is a small, friendly sample (171 manifests from npm's own tree, the demo and this repo). Before
adopting the rules we wanted a bigger benign corpus, and a check on one rule in particular: whether
`BIN_SHADOWS_SYSTEM_COMMAND` (HIGH, with a long list of command names) fires on a real popular package.

**Method.** For each of the 635 names in `src/metadata/popular.js`: `GET https://registry.npmjs.org/<name>/latest` (a
read-only request for one JSON manifest; nothing downloaded as a tarball, installed or executed), then the unchanged
`checkMetadata()` on it. First, a `HEAD` request for each name: **all 635 exist** (a made-up name returns 404, a scoped
name works with `%2f`), so the snapshot has no invented entries. That proves existence, not popularity: the download
API is not reachable from the session that did this.

**Result: 635 of 635 manifests parsed, 0 HIGH, 2 MEDIUM, 19 LOW, 144 INFO.**

| Finding | Count | Notes |
|---|---|---|
| `BIN_SHADOWS_SYSTEM_COMMAND` (HIGH) | **0** | The hypothesis that a real popular package ships a bin named `code`, `open`, `test`, `find`... was not borne out. |
| `INSTALL_SCRIPT_SUSPICIOUS` (MEDIUM) | 2 | `core-js@3.51.0` and `nx@24.1.0`: `postinstall` is `node -e "try{require('./postinstall')}catch(e){}"`. An honest pattern that the inline-`node -e` indicator matches by design. MEDIUM is reported but never changes an outcome (only HIGH metadata findings reach REVIEW). |
| `DEPENDENCY_NOT_FROM_REGISTRY` (LOW) | 16 | |
| `MANY_DEPENDENCIES` (LOW) | 2 | |
| `IMPLAUSIBLE_VERSION` (LOW) | 1 | |
| `INSTALL_SCRIPT_DECLARED` (INFO) | 19 | |
| `LIFECYCLE_HOOK_DECLARED` (INFO) | 124 | `prepare` and friends. |

**What this cannot show.** Every name in the corpus is an exact popular name, which is never a squat, so this run says
nothing about `TYPOSQUAT` false positives (the leave-one-out number above is still the measure for that). It uses each
package's latest version only, so a rule that fired on an older release would not appear. Popular packages are the
easy case for honesty: a long tail of small packages is where unusual `bin` names live.
