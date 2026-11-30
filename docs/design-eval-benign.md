# The benign half of the evaluation

The malicious half measures how often TASTER catches a bad package. The benign half measures how often it cries wolf on
a good one. Both go through `eval:run` and the same four categories; on this half any flag is a false positive.

Three steps, each pure or download-only (nothing here installs or runs a package):

1. **Resolve** (`npm run eval:resolve-benign`, `src/eval/benign-resolve.js`): each of the 635 names in `src/metadata/popular.js`
   becomes a pinned candidate in `datasets/benign-candidates.json` (version, sha512 integrity, which install scripts the
   registry metadata lists, `gypfile`, `deprecated`). Registry text is hostile data: only booleans and validated strings are
   kept. A 404 is `not-found`; other failures retry twice and then become `error`, and a file with any error is never written.
2. **Select** (`npm run eval:select-benign`, `src/eval/select-benign.js`): seed `taster-benign-2026-11`. Every candidate
   that declares an install script is taken (a census: there are only 17, and they are where a false positive is most
   likely), plus 13 drawn from the rest, 30 in all. The draw reads only the frozen file and does not depend on its order.
   Its `datasetCommit` slot holds the candidates file's names hash, which is what `eval:run` compares.
3. **Fetch** (`npm run eval:fetch-benign -- --out=<dir>`, `src/eval/fetch-benign.js`): `npm pack name@version
   --ignore-scripts` against the pinned registry, then the sha512 is recomputed from the bytes and compared with the pin.
   A mismatch is `fetch-failed` at stage `integrity`: we never substitute another version, because that would make the
   benign set depend on what the registry said on the day. Output is the same `fetched.json` the malicious fetch writes.

## Decisions (and why)

- **Census, not a draw of 15 from 17.** A draw of 15 of 17 pretends to a randomness it does not have.
- **Lifecycle comes from the tarball**, not from the registry metadata. The tarball is what the installer unpacks. The
  registry's claim is kept in the candidate file, and the disagreement is recorded per sample as `registryLifecycleMatches`.
- **Deprecated packages stay eligible.** They are real popular packages (26 of 635).
- **A could-not-run benign sample is reported as a "false FAILED"**, not dropped: a user running `taster check` on that
  project would see a check that could not run.

## Finding from the first real fetch (a preview run, 30 of 30 downloaded, all integrity checks passed)

By registry metadata 17 candidates declare an install script; by the tarballs' own `package.json` only 15 do.
`fsevents@2.3.3` (registry: `install`) and `zlib@1.0.5` (registry: `preinstall`) have **no** install script in their
tarball's `package.json`. We do not yet know why the metadata and the tarball disagree for these two (not investigated).
Consequences, stated so nobody is surprised later:

- The draw's `subtype` counts 17 install-script rows, the summary's stratum (from the fetched lifecycle) counts 15.
  Both are right about different things; neither is edited to match the other.
- `fsevents` has a build script (`node-gyp rebuild`) in its `build` field but no `install` script in the tarball.

## Known limits

- Only 17 of 635 popular names declare an install script, so that stratum is small by construction.
- Popular packages are well maintained, and `popular.js` is also stage 2's exact-match shield, so the false-positive rate
  measured here is a **lower bound** for real projects.
- Many of the install-script packages are native or binary-downloading (`sqlite3`, `bcrypt`, `canvas`, `puppeteer`,
  `cypress`, `esbuild`, `node-sass`, `@swc/core`). Offline installs of those are expected to fail (a hypothesis, not yet
  run on this half), which would show up as false FAILED.
- `latest` is whatever was latest at `resolvedAt`. A later resolve would give a different file, so the committed file is
  the dataset and the script is only how it was made.
- The CLI scripts are glue and are not unit-tested; the logic they call is.
