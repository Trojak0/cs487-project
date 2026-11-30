# Demo recording script

One continuous take on the VM; cut the waiting in editing. Every expected outcome below comes from a fixture
whose result is already pinned by a live test or `npm run live:check`, except where marked *(not yet run)*.

## Prepare (off camera)

```bash
cd ~/cs487-project && git checkout main && git pull origin main
npm link                                  # puts `taster` on PATH
npm run check                             # sandbox usable?
npm test 2>&1 | grep -E "^(# |ℹ )(tests|pass|fail)"     # expect 0 failures
grep -c ANTHROPIC_API_KEY .env            # 1 = model available (needed for take 1 and the optional take 9)

# one directory per take, built up front (nothing runs: packing only)
rm -rf /tmp/demo && mkdir -p /tmp/demo
for p in require-time-pkg:blocked-require redteam-wrapped-downloader:review redteam-nodeenv-gate:gate; do
  node scripts/demo-project.js "${p%%:*}" "/tmp/demo/${p##*:}"
done
mkdir /tmp/demo/empty                     # no package.json: the check cannot even start
```

Rehearse every take once, then clear the screen and start recording: `clear` and a short prompt (`PS1='$ '`),
large font, window about 110 columns wide.

## Takes

| # | Shows | Command | Expected |
|---|---|---|---|
| 1 | **PASS**, a real project with a real install script, model ON | `taster check examples/mandelbrot` | `Model: ON`, six `[n/6]` lines, esbuild's postinstall "did nothing suspicious", `VERDICT PASS`, exit 0 |
| 2 | **BLOCKED**: clean-looking dependency, hostile transitive dependency, caught at install time | `npm run demo:check-hostile` | `taster-evil-dep` with credential, startup-file and outbound bullets, "The other N packages looked fine", `VERDICT BLOCKED`, exit 1 |
| 3 | **BLOCKED** a different way: nothing at install, attacks when loaded | `taster check /tmp/demo/blocked-require --no-llm` | install quiet, blocked by the exercise step, `VERDICT BLOCKED` |
| 4 | The honest limit: the same project install-only | `taster check /tmp/demo/blocked-require --no-llm --fast` | `VERDICT PASS` and "Not checked: anything that only happens when the code is loaded or called (--fast)" |
| 5 | **REVIEW**: suspicious, not proven | `taster check /tmp/demo/review --no-llm --fast` | a `curl (via sudo)` downloader finding, `Nothing here is proven malicious...`, `VERDICT REVIEW`, exit 2 |
| 6 | **BLOCKED** by an env-gated payload: default misses it | `taster check /tmp/demo/gate --no-llm` then `taster check /tmp/demo/gate --no-llm --env-variants` | first `PASS` (a known hole, in `docs/STATUS.md`), second `BLOCKED` |
| 7 | **FAILED** is never a pass | `taster check /tmp/demo/empty`; `echo $?` | `VERDICT FAILED   could not prepare the check`, exit 3 |
| 8 | **Verbose**: everything behind the summary | `taster check /tmp/demo/blocked-require --no-llm -v` | live run lines, per-package table with the JEV column, exercise detail, same `VERDICT` block at the end (long: scroll or cut) |
| 9 | optional: the model's own test program | `taster check /tmp/demo/blocked-require -v` | `Model: ON`, the model-written program in the detail, about $0.002 *(not yet run in this form)* |

Close with `echo $?` after take 2 to show the exit code a CI job would see, and `taster check --json /tmp/demo/review --no-llm --fast | head -c 600` if you want to show the machine-readable form.

## Notes for the edit

- Waiting: step 4 (the exercise step) is the long one; the `[4/6]` line says so.
- Takes 3, 5 and 6 print `Checked in X.Xs`; they are quick and need little cutting.
- Everything printed is escaped and the sandbox has no network; nothing in these fixtures touches a real file or address.
