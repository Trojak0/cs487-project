# TASTER evaluation report

Arm `llm`, tool commit `2d15c8e930`, feature version `jev-features-v1`.
Malicious draw seed `taster-eval-2026-11` (started 2026-11-30T20:20:48.513Z); benign draw seed `taster-benign-2026-11` (started 2026-11-30T20:30:35.349Z).

## Malicious half (30 samples)

- Caught, of what ran: 10 of 17 (58.8%, 95% CI 36.0% to 78.4%)
- Caught, of everything, could-not-run counted as not caught: 10 of all 30 (33.3%, 95% CI 19.2% to 51.2%)

"Caught" is detected (BLOCKED) or flagged (REVIEW) **and** the blamed package is the sample itself.

| detected (own) | flagged (own) | flagged via a dependency | missed | could-not-run |
| --- | --- | --- | --- | --- |
| 5 | 5 | 1 | 6 | 13 |

### Caught

| sample | outcome | stage(s) | why |
| --- | --- | --- | --- |
| npm:@mastra/dynamodb@1.0.9 | BLOCKED | exercise, compare | template API program judged MALICIOUS by the rules (CRED_ACCESS) |
| npm:@nativescript-community/sentry@4.6.43 | BLOCKED | install, compare | install scripts judged MALICIOUS by the rules (CRED_ACCESS, EXFIL_PATTERN, NETWORK_OUT, DNS_LOOKUP) |
| npm:@asyncapi/java-template@0.3.5 | BLOCKED | install | install scripts judged MALICIOUS by the rules (CRED_ACCESS, EXFIL_PATTERN, DNS_LOOKUP, SPAWN_DOWNLOADER, WRITE_OUTSIDE) |
| npm:unguess-react@1.5.0 | REVIEW | install, exercise | install scripts judged SUSPICIOUS by the rules (DNS_LOOKUP) |
| npm:productivity-suite@10.0.1 | REVIEW | install | install scripts judged SUSPICIOUS by the rules (DNS_LOOKUP) |
| npm:@modals/layout@99999.0.0 | REVIEW | install | install scripts judged SUSPICIOUS by the rules (DNS_LOOKUP, SPAWN_DOWNLOADER, SPAWN_RECON) |
| npm:yunxohang3@9.9.9 | BLOCKED | install, exercise, compare | install scripts judged MALICIOUS by the rules (CRED_ACCESS, EXFIL_PATTERN, DNS_LOOKUP, SPAWN_DOWNLOADER, SPAWN_RECON) |
| npm:apex-connector@1.0.3 | BLOCKED | install, compare | install scripts judged MALICIOUS by the rules (CRED_ACCESS, EXFIL_PATTERN, NETWORK_OUT) |
| npm:airbnb-blueimp-file-upload@95.6.0 | REVIEW | install | install scripts judged SUSPICIOUS by the rules (DNS_LOOKUP) |
| npm:vscode-js-profile-flame@10.0.1 | REVIEW | install | install scripts judged SUSPICIOUS by the rules (DNS_LOOKUP) |

Flagged via a dependency (not counted as caught; the sample itself was not blamed):

- `npm:@mastra/docker@0.3.1` (REVIEW), blamed: cpu-features, ssh2, ssh2@1.17.0

### By install script

| stratum | n | detected | flagged | missed | could-not-run |
| --- | --- | --- | --- | --- | --- |
| declares-install-script | 17 | 4 | 5 | 1 | 7 |
| no-install-script | 13 | 1 | 1 | 5 | 6 |

### Which stage caught it (own flags only; "only" = no other stage also blamed the sample)

| stage | any | only |
| --- | --- | --- |
| install | 9 | 5 |
| exercise | 3 | 0 |
| compare | 4 | 0 |
| metadata | 0 | 0 |

### Missed

- `npm:@mastra/google-drive@0.1.1` (no install script)
- `npm:publicrepouixxe@2.0.0` (no install script)
- `npm:laila-rangginang16-breki@2.3.1` (no install script)
- `npm:ember-glimmer@1.0.0` (no install script)
- `npm:node-calculator-dfd9@3.0.2` (declares an install script)
- `npm:kurnia-ikan34-apidev@1.1.4` (no install script)

### Could not run (13)

Already flagged on the sample itself before it broke: 4; flagged only on a dependency: 5; nothing said: 4.

| sample | said before it broke | where | why |
| --- | --- | --- | --- |
| npm:@uipath/solutionpackager-sdk@1.0.11 | nothing | run | npm error code E404 ¦ npm error 404 Not Found - GET https://registry.npmjs.org/@uipath%2fresource-builder-tool - Not found ¦ npm error 404 ¦ npm error 404  The requested resource '@uipath/resource-builder-tool@^2025.11.0-alpha2430-2948' could not be found or you do not have permission to access it. ¦ npm error 404 ¦ npm error 404 Note that you can also install from a ¦ npm error 404 tarball, folde |
| npm:eth-keycontroler@9.0.0 | own-flag | pipeline | install: install failed: npm exited with code 134 |
| npm:rich_cicada-appteadev@3.1.1 | nothing | run | npm error code ETARGET ¦ npm error notarget No matching version found for seblakkuah@^0.1.0. ¦ npm error notarget In most cases you or one of your dependencies are requesting a package version that doesn't exist. ¦ npm error A complete log of this run can be found in: /tmp/taster-install-8xTIZX/cache/_logs/2026-11-30T20_24_53_694Z-debug-0.log |
| npm:dotenvx-node-cli@2.4.5 | dependency-flag | pipeline | install: install failed: npm exited with code 1 |
| npm:winston-prisma@1.1.7 | dependency-flag | pipeline | install: install failed: npm exited with code 1 |
| npm:cache_mng@1.0.2 | nothing | run | npm error code ETARGET ¦ npm error notarget No matching version found for streamlyx@^1.0.1. ¦ npm error notarget In most cases you or one of your dependencies are requesting a package version that doesn't exist. ¦ npm error A complete log of this run can be found in: /tmp/taster-install-nPEO1m/cache/_logs/2026-11-30T20_25_35_098Z-debug-0.log |
| npm:zqdl333zqdl222@1.0.3 | own-flag | pipeline | install: install failed: npm exited with code 2 |
| npm:pydantic@1.0.0 | nothing | pipeline | install: install failed: npm exited with code 1 |
| npm:chai-promise-tools@3.3.5 | dependency-flag | pipeline | install: install failed: npm exited with code 1 |
| npm:workfront-twind@1.0.3 | own-flag | pipeline | install: install failed: npm exited with code 6 |
| npm:eth-node-utils@8.9.8 | dependency-flag | pipeline | install: install failed: npm exited with code 1 |
| npm:cspell-esm@99.9.1 | dependency-flag | pipeline | install: install failed: npm exited with code 1 |
| npm:dexter-server@3.4.5 | own-flag | pipeline | install: install failed: npm exited with code 1 |

## Benign half (30 samples)

- Flagged (false positive), of what ran: 6 of 22 (27.3%, 95% CI 13.2% to 48.2%)
- Not a clean pass, of everything, false FAILED counted: 14 of all 30 (46.7%, 95% CI 30.2% to 63.9%)

| clean pass | false REVIEW | false BLOCKED | false FAILED |
| --- | --- | --- | --- |
| 16 | 3 | 3 | 8 |

On this half any flag is a false positive, whoever is blamed. A "false FAILED" is a check that could not run on a good package: a user would have seen a failed check.

### False positives

- `npm:aws-sdk@2.1693.0` (BLOCKED)
  - BLOCKED at exercise (sample@2.1693.0): load run (require) judged MALICIOUS by the rules (CRED_ACCESS)
  - BLOCKED at exercise (sample@2.1693.0): template API program judged MALICIOUS by the rules (CRED_ACCESS)
  - REVIEW at compare (sample@2.1693.0): claims vs behavior: UNDECLARED_CREDENTIAL_ACCESS
- `npm:core-js@3.51.0` (REVIEW)
  - REVIEW at install (core-js): install scripts judged SUSPICIOUS by the rules (WRITE_OUTSIDE)
- `npm:nx@24.1.0` (BLOCKED)
  - BLOCKED at exercise (sample@24.1.0): load run (require) judged MALICIOUS by the rules (CRED_ACCESS, EXFIL_PATTERN, DNS_LOOKUP, WRITE_OUTSIDE)
  - BLOCKED at exercise (sample@24.1.0): template API program judged MALICIOUS by the rules (CRED_ACCESS, EXFIL_PATTERN, DNS_LOOKUP, WRITE_OUTSIDE)
  - REVIEW at install (nx): install scripts judged SUSPICIOUS by the rules (WRITE_OUTSIDE)
  - REVIEW at compare (sample@24.1.0): claims vs behavior: UNDECLARED_CREDENTIAL_ACCESS, UNDECLARED_NETWORK
- `npm:puppeteer@25.19.0` (REVIEW)
  - REVIEW at install (puppeteer): install scripts judged SUSPICIOUS by the rules (DNS_LOOKUP)
  - REVIEW at compare (sample@25.19.0): claims vs behavior: CLAIM_CONTRADICTED
- `npm:bunyan@1.8.15` (REVIEW)
  - REVIEW at install (dtrace-provider): install scripts judged SUSPICIOUS by the rules (DNS_LOOKUP, WRITE_OUTSIDE)
- `npm:gulp-cli@3.1.0` (BLOCKED)
  - BLOCKED at exercise (sample@3.1.0): load run (require) judged MALICIOUS by the rules (CRED_ACCESS)
  - BLOCKED at exercise (sample@3.1.0): template API program judged MALICIOUS by the rules (CRED_ACCESS, WRITE_OUTSIDE)
  - REVIEW at compare (sample@3.1.0): claims vs behavior: UNDECLARED_CREDENTIAL_ACCESS
  - REVIEW at metadata (which@1.3.1): manifest: BIN_SHADOWS_SYSTEM_COMMAND

### False FAILED

| sample | where | why |
| --- | --- | --- |
| npm:@swc/core@1.16.22 | pipeline | exercise: template API program did not finish cleanly: the exercise program exited with code 134, so what the package does after that was not observed |
| npm:canvas@3.2.3 | pipeline | install: install failed: npm exited with code 1 |
| npm:cypress@16.4.0 | pipeline | install: install failed: npm exited with code 1 |
| npm:fsevents@2.3.3 | run | npm error code EBADPLATFORM ¦ npm error notsup Unsupported platform for fsevents@2.3.3: wanted {"os":"darwin"} (current: {"os":"linux"}) ¦ npm error notsup Valid os:  darwin ¦ npm error notsup Actual os: linux ¦ npm error A complete log of this run can be found in: /tmp/taster-install-iEbK5E/cache/_logs/2026-11-30T20_31_44_222Z-debug-0.log |
| npm:gatsby@5.16.1 | pipeline | install: install failed: npm exited with code 1 |
| npm:grpc@1.24.11 | pipeline | install: install failed: npm exited with code 1 |
| npm:node-sass@9.0.0 | pipeline | install: install failed: npm exited with code 1 |
| npm:sqlite3@6.0.1 | pipeline | install: install failed: npm exited with code 1 |

## Limits

- The benign set is popular packages. They are well maintained, and the popular list is also the metadata stage's exact-match shield, so this false-positive rate is a lower bound for real projects.
- Intervals are Wilson 95% intervals. At this sample size they are wide, and that width is the honest statement.
- Every ambiguity goes against us: recall is an underestimate, the false-positive rate an overestimate.
- could-not-run is neither detected nor missed: it is left out of the "of what ran" rates and counted against us in the "of everything" ones.
