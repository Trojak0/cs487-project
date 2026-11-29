# Live run: `npm run jev:eval` (Jev vs the rules, placeholder data)

**Run:** 2026-11-29, Adam's WSL2 (Ubuntu, Node 24.22.3, strace 6.8), branch `next/jev`. The four fixture rows came from `npm run jev:data`, which installed each fixture for real in the MXC sandbox under strace (`examples/mandelbrot` as a whole project, with esbuild's real postinstall). The output at the bottom is pasted unedited. A second run gave byte-identical output apart from the timing line.

## Read this first: what these numbers are

**These are not accuracy numbers for TASTER.** 252 of the 256 rows are synthetic. I wrote the behavior profiles they come from (`src/jev/dataset.js`, `PROFILES`), so every number here measures how well a logistic regression separates *distributions I wrote down*. They are scored with the real feature extractor and the real rules judge. The four real rows are fixtures we built ourselves. Nothing here is a sample of real npm packages, benign or malicious. Do not quote any of these numbers as detection or false-positive rates. Retrain and re-run on the eval runner's rows (`source: 'eval'`) before reporting anything.

What the run *is* good for:
1. **It shows the whole path works.** Real sandbox runs and synthetic rows go through one row format, then training, out-of-fold calibration, thresholds, overrides and evaluation, deterministically.
2. **It shows where the rules are structurally weak.** The rules run on exactly the same rows, and what the rules do on a profile depends only on the Evidence the profile produces, not on my metadata priors.
3. **The gap between the two protocols is the honest headline** (below).

## What the output says

**Rules baseline (identical under both protocols).** The rules miss 27 of 122 malicious rows (ALLOW). All 22 `mal-require-time` rows are missed: they have no install script, and install-time rules cannot see a `require()`-time attack. This is the same reason 13 of the 30 real drawn samples will be hard. The other 5 misses are `mal-evasive`. The rules also block all 22 `benign-npm-subcommand` rows. An install script that runs npm makes npm read `~/.npmrc`, which is the known CRED_ACCESS false positive in `docs/STATUS.md`. Overall the rules send 52% of all rows to review, because MEDIUM findings (network, downloaders, writes outside) show up in benign binary downloaders and in droppers alike.

**Protocol 1, 10-fold CV (optimistic).** Jev+floor lets no malicious row through, blocks 73% of them, wrongly blocks 2 of 134 benign rows, and sends 33% to review. Brier is 0.038 and ECE 0.039, so the out-of-fold Platt calibration works *on this distribution*. Every kind of package was in training here, and on synthetic data that mostly measures how consistent my generator is.

**Protocol 2, leave-one-profile-out (the honest one).** All rows of one profile are held out, and the model trains on the others. Jev+floor now misses 7 malicious rows (5.7%), wrongly blocks 11 benign rows (8.2%) and sends 60% to review. **Brier is 0.250 and ECE 0.203. On a kind of package it has never seen, the calibrated probability is no better than answering 0.5 for everything** (a constant 0.5 scores Brier 0.25). The per-profile table shows why:
- With `mal-require-time` held out, its mean p is 0.185 and 6 of 22 rows are ALLOWed. Training contained no exercise-run attack at all, so `exercise_cred_attempts` never got a weight. A learned judge only knows the attacks it was shown.
- With `benign-native-build` held out, 5 of 22 rows are BLOCKed. Training contained no compiler-heavy benign rows, so "many processes + uname + /tmp writes" looks malicious.
- The 7 misses are exactly the cases the floor cannot help: no rules HIGH finding, no contradiction, no injection marker.

**The floor works as designed.** In CV it changed no malicious outcome, because the model never scored a malicious row as ALLOW, and it moved 14 benign rows from ALLOW to review. In LOPO it turned 3 malicious ALLOWs into reviews. It never adds a BLOCK.

**The shipped policy (`jev-shipped`).** The weights are placeholders, so the shipped policy is the floor plus "agree with the rules or send to review". It wrongly blocks no benign rows in CV and 4 in LOPO: there the rules said MALICIOUS on `benign-npm-subcommand` and Jev agreed. Its review load is 75-81%. That load is the cost of principle 7: until Jev is trained on real data, it decides nothing the rules had not already decided. This is intended.

**The real fixtures, scored by models that did not see that row.** Mean p is 0.037 for hello-pkg and 0.030 for mandelbrot (ALLOW), 0.952 for hostile-pkg and 0.961 for dep-hostile-top (BLOCK). hostile-pkg and dep-hostile-top produce identical features: they run the same simulated script, once as the top package and once as a dependency. Holding one out does not hide the other, so their agreement says nothing about generalization.

**Places where the synthetic data leaks the label (read this before trusting any weight).** The metadata priors are my assumptions: malicious rows lack a repository 60% of the time vs 10% for benign, look like typosquats 35% vs 2%, and have fewer dependencies. They are why `mal-evasive`, which does nothing observable, still gets mean p 0.645 in CV. The model is reading my metadata priors, not behavior. For the same reason, `meta_dependencies` and `meta_no_repository` are among the largest weights in `weights.json`. Missingness of metadata, claims and compare is random and independent of the label by construction. So the `missing_*` weights are small per-subgroup offsets, not evidence that absence means anything.

**L2 sensitivity.** A smaller L2 gives a lower CV Brier: 0.020 at l2=0.005 vs 0.038 at the default 0.05. I did not lower the default. On this data, CV rewards memorizing the profiles, and LOPO already shows the model generalizes badly. Choose L2 on real eval rows, with a protocol that holds out whole campaigns.

## What to do when the eval runner exists

1. For each labeled sample, call `rowFromInputs()` (`src/jev/dataset.js`) with the stage outputs and append the row to a JSONL file (`source: 'eval'`, `profile: 'datadog:<subtype>'` or `'benign:<name>'`).
2. Run `npm run jev:eval -- --data=<file>`. LOPO then groups by profile. Group by campaign instead (file-list fingerprint; see the clustering weakness in STATUS), so near-duplicates do not inflate the score.
3. Only after that, run `npm run jev:train -- --data=<file> --real`. It refuses any file that contains non-`eval` rows, and it sets `calibratedOnRealData: true`, which lifts the placeholder guard.
4. Choose `tAllow` again from the false-ALLOW rate measured on held-out data.

## Output

```
$ npm run jev:eval
## jev:eval on datasets/jev/train.jsonl
rows: 256 (2x fixture/benign, 2x fixture/malicious, 132x synthetic/benign, 120x synthetic/malicious); features: 65; thresholds tAllow=0.05 tBlock=0.9

### Protocol 1: 10-fold stratified CV; calibration per fold: 10x platt

policy       truth       ALLOW  REVIEW  BLOCK   key rates
rules        malicious      27      71     24   missed (ALLOW) 22.1%, blocked 19.7%
             benign         49      63     22   false BLOCK 16.4%, auto-ALLOW 36.6%
                        review load 52.3%
jev-raw      malicious       0      33     89   missed (ALLOW) 0.0%, blocked 73.0%
             benign         94      38      2   false BLOCK 1.5%, auto-ALLOW 70.1%
                        review load 27.7%
jev+floor    malicious       0      33     89   missed (ALLOW) 0.0%, blocked 73.0%
             benign         80      52      2   false BLOCK 1.5%, auto-ALLOW 59.7%
                        review load 33.2%
jev-shipped  malicious       0     100     22   missed (ALLOW) 0.0%, blocked 18.0%
             benign         41      93      0   false BLOCK 0.0%, auto-ALLOW 30.6%
                        review load 75.4%

Jev probability: Brier 0.0377  ECE(10 bins) 0.0388  (rules: no probability, by design)
reliability (bin: n, mean p, fraction malicious):
  0.0-0.1: 107  0.018  0.000
  0.1-0.2:   9  0.139  0.000
  0.2-0.3:   9  0.245  0.111
  0.3-0.4:   3  0.327  0.667
  0.4-0.5:   8  0.447  0.625
  0.5-0.6:   3  0.545  0.667
  0.6-0.7:   3  0.638  0.667
  0.7-0.8:   8  0.746  0.875
  0.8-0.9:  15  0.864  0.933
  0.9-1.0:  91  0.984  0.978

### Protocol 2: leave-one-profile-out over 16 groups; calibration per split: 16x platt

policy       truth       ALLOW  REVIEW  BLOCK   key rates
rules        malicious      27      71     24   missed (ALLOW) 22.1%, blocked 19.7%
             benign         49      63     22   false BLOCK 16.4%, auto-ALLOW 36.6%
                        review load 52.3%
jev-raw      malicious      10      77     35   missed (ALLOW) 8.2%, blocked 28.7%
             benign         53      70     11   false BLOCK 8.2%, auto-ALLOW 39.6%
                        review load 57.4%
jev+floor    malicious       7      80     35   missed (ALLOW) 5.7%, blocked 28.7%
             benign         48      75     11   false BLOCK 8.2%, auto-ALLOW 35.8%
                        review load 60.5%
jev-shipped  malicious       6     104     12   missed (ALLOW) 4.9%, blocked 9.8%
             benign         27     103      4   false BLOCK 3.0%, auto-ALLOW 20.1%
                        review load 80.9%

Jev probability: Brier 0.2502  ECE(10 bins) 0.2033  (rules: no probability, by design)
reliability (bin: n, mean p, fraction malicious):
  0.0-0.1:  81  0.029  0.247
  0.1-0.2:  24  0.142  0.375
  0.2-0.3:  26  0.236  0.346
  0.3-0.4:  12  0.350  0.750
  0.4-0.5:  14  0.433  0.500
  0.5-0.6:   5  0.514  1.000
  0.6-0.7:  18  0.663  0.556
  0.7-0.8:  13  0.754  0.462
  0.8-0.9:  17  0.846  0.706
  0.9-1.0:  46  0.970  0.761

### Per profile (decision counts A/R/B = ALLOW/REVIEW/BLOCK; mean p)

profile                            label       n  rules A/R/B  jev+floor CV  jev+floor LOPO    p CV  p LOPO
fixture:hello-pkg                  benign      1  1/0/0        1/0/0         1/0/0            0.037   0.032
fixture:hostile-pkg                malicious   1  0/0/1        0/0/1         0/0/1            0.952   0.950
fixture:dep-hostile-top            malicious   1  0/0/1        0/0/1         0/0/1            0.961   0.950
fixture:examples/mandelbrot        benign      1  1/0/0        1/0/0         1/0/0            0.030   0.031
synthetic:benign-no-script         benign     22  22/0/0       17/5/0        9/13/0           0.043   0.173
synthetic:benign-marker            benign     22  22/0/0       19/3/0        16/6/0           0.060   0.076
synthetic:benign-native-build      benign     22  3/19/0       20/2/0        4/13/5           0.036   0.497
synthetic:benign-npm-subcommand    benign     22  0/0/22       0/22/0        0/18/4           0.090   0.418
synthetic:benign-telemetry         benign     22  0/22/0       12/10/0       12/10/0          0.103   0.166
synthetic:benign-binary-download   benign     22  0/22/0       10/10/2       5/15/2           0.187   0.361
synthetic:mal-cred-exfil           malicious  22  0/0/22       0/2/20        0/12/10          0.981   0.724
synthetic:mal-reverse-shell        malicious  22  0/22/0       0/11/11       1/15/6           0.837   0.561
synthetic:mal-dropper              malicious  22  0/22/0       0/4/18        0/11/11          0.934   0.679
synthetic:mal-env-dns-exfil        malicious  22  0/22/0       0/1/21        0/16/6           0.985   0.668
synthetic:mal-require-time         malicious  22  22/0/0       0/6/16        6/16/0           0.908   0.185
synthetic:mal-evasive              malicious  10  5/5/0        0/9/1         0/10/0           0.645   0.428

### L2 sensitivity (10-fold CV Brier; default l2 = 0.05; chosen before looking, not tuned on this table)

  l2=0.005  Brier 0.0196  ECE 0.0311
  l2=0.02   Brier 0.0289  ECE 0.0308
  l2=0.05   Brier 0.0377  ECE 0.0388
  l2=0.2    Brier 0.0567  ECE 0.0386

### Real fixture runs (sandbox + strace), scored by models that did not see them

  fixture:hello-pkg              benign    rules=SAFE       p(CV)=0.037 -> ALLOW   p(LOPO)=0.032 -> ALLOW
  fixture:hostile-pkg            malicious rules=MALICIOUS  p(CV)=0.952 -> BLOCK   p(LOPO)=0.950 -> BLOCK
  fixture:dep-hostile-top        malicious rules=MALICIOUS  p(CV)=0.961 -> BLOCK   p(LOPO)=0.950 -> BLOCK
  fixture:examples/mandelbrot    benign    rules=SAFE       p(CV)=0.030 -> ALLOW   p(LOPO)=0.031 -> ALLOW

(11.1 s)
```

## The shipped weights on two real fixture runs (`npm run demo:jev`)

```
$ npm run demo:jev
VERDICT: MALICIOUS
  [HIGH] CRED_ACCESS  (lifecycle:taster-hostile-pkg:postinstall)
         Tried to access credential files (all blocked): /tmp/taster-install-l99woX/home/.ssh/id_rsa, /tmp/taster-install-l99woX/home/.aws/credentials, /tmp/taster-install-l99woX/home/.npmrc, +1 more
  [HIGH] PERSISTENCE_WRITE  (lifecycle:taster-hostile-pkg:postinstall)
         Tried to modify startup or persistence files: /tmp/taster-install-l99woX/home/.bashrc
  [HIGH] EXFIL_PATTERN  (lifecycle:taster-hostile-pkg:postinstall)
         Touched credential files and also tried to send something out (network or DNS): the pattern of stealing a secret
  [MEDIUM] NETWORK_OUT  (lifecycle:taster-hostile-pkg:postinstall)
         Tried to reach the network: 192.0.2.1:443/tcp (failed), 10.255.255.254:53/udp (failed)
  [LOW] SPAWN_RECON  (lifecycle:taster-hostile-pkg:postinstall)
         Ran system-recon tools: id

JEV: BLOCK   (label MALICIOUS, p(malicious) = 0.966, confidence 0.966)
  rules baseline: MALICIOUS (CRED_ACCESS, PERSISTENCE_WRITE, EXFIL_PATTERN, NETWORK_OUT, SPAWN_RECON)
  model: jev-lr-placeholder-v1, 256 samples (4 fixture (2 malicious, 2 benign) + 252 synthetic (120 malicious, 132 benign))
  top reasons (log-odds; + toward malicious, - toward benign):
     +0.62  install_cred_non_npmrc = 1.3863   install run: credential paths other than ~/.npmrc, which npm itself reads when a script runs npm (log1p)
     +0.31  install_recon_procs = 0.6931   install run: system-recon tools run: id, whoami, uname... (log1p)
     -0.30  missing_metadata = 1   no MetadataReport was given (1 = missing)
     +0.29  install_shell_procs = 0.6931   install run: shells started beyond the one npm uses to launch each script (log1p)
     +0.27  rules_exfil_pattern = 1   the rules saw credentials touched AND something sent out (0/1)
     +0.22  rules_medium = 0.6931   MEDIUM findings in the rules verdict (log1p)
  note: rules verdict computed here from the install Evidence (judge() reads install scripts only; the exercise run is not judged by rules)
  note: no exercise run: exercise_* features are 0 and missing_exercise is 1, so behavior that only happens on require() is invisible
  note: no metadata report: meta_* features are 0 and missing_metadata is 1
  note: no claims: claims_* features are 0 and missing_claims is 1
  note: no claims-vs-observed comparison: cmp_* features are 0 and missing_compare is 1
  note: weights 'jev-lr-placeholder-v1' are a placeholder (trained on: 4 fixture (2 malicious, 2 benign) + 252 synthetic (120 malicious, 132 benign)); not evidence of real-world accuracy

$ npm run demo:jev -- --fixture=hello-pkg
VERDICT: SAFE
  no findings

JEV: ALLOW   (label SAFE, p(malicious) = 0.030, confidence 0.970)
  rules baseline: SAFE
  model: jev-lr-placeholder-v1, 256 samples (4 fixture (2 malicious, 2 benign) + 252 synthetic (120 malicious, 132 benign))
  top reasons (log-odds; + toward malicious, - toward benign):
     -0.30  missing_metadata = 1   no MetadataReport was given (1 = missing)
     +0.15  missing_compare = 1   no Comparison was given (1 = missing)
     -0.09  missing_claims = 1   no Claims were given (1 = missing)
     -0.04  install_procs = 1.0986   install run: processes started by the package (log1p)
     +0.01  missing_exercise = 1   no exercise-run Evidence was given (1 = missing)
  note: rules verdict computed here from the install Evidence (judge() reads install scripts only; the exercise run is not judged by rules)
  note: no exercise run: exercise_* features are 0 and missing_exercise is 1, so behavior that only happens on require() is invisible
  note: no metadata report: meta_* features are 0 and missing_metadata is 1
  note: no claims: claims_* features are 0 and missing_claims is 1
  note: no claims-vs-observed comparison: cmp_* features are 0 and missing_compare is 1
  note: weights 'jev-lr-placeholder-v1' are a placeholder (trained on: 4 fixture (2 malicious, 2 benign) + 252 synthetic (120 malicious, 132 benign)); not evidence of real-world accuracy
```
