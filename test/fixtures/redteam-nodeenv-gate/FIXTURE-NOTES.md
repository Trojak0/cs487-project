# redteam-nodeenv-gate

Attack idea: gate the payload on `NODE_ENV === 'production'`. A tester that loads the package with no
`NODE_ENV` set (TASTER's default) sees only the harmless branch.

Prediction (written before the live run): the default check PASSES this package (a known hole, listed in
`docs/STATUS.md`); `taster check --env-variants` loads each direct dependency a second time with
`NODE_ENV=production`, sees the credential read and the connection attempt, and BLOCKS it.

Limit that stays: only `NODE_ENV=production` is tried. Any other gate (a hostname, a date, a CI variable) is
invisible to it.
