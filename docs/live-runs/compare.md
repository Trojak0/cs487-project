# Live run: stage 7 (claims vs observed) on the fixtures

**What ran:** `node src/compare/live.js`, 2026-11-28 23:05 CST, on Adam's WSL2 machine (Ubuntu, Node 24.22.3, npm 11.19.1, strace 6.8, MXC sandbox, scripts-only tracing). Each fixture is packed, installed in the sandbox under strace, normalized into Evidence and compared with a **hand-built Claims object**. Stage 3 (`src/claims/`) is being built in parallel, so the Claims stand in for it. They follow `src/claims/types.js` exactly and are written in `src/compare/live.js` from what each fixture's `package.json` and code say. The rules verdict for the same Evidence is printed under each comparison.

**What did not run:** no exercise run. Stage 4 (`src/exercise/`) is not built yet, so every comparison here uses the install run only. Statements about `import`/`runtime` would get a "no exercise run was provided" note; the cases below avoid them except the environment one. The output below is the real output, pasted unedited. Temporary directory names (`taster-install-XXXXXX`) differ per run.

## What to look for

1. **hello-pkg (honest).** Nothing notable happened: the postinstall writes `postinstall-ran.txt` inside its own package folder, and writes there are expected, not behavior. So the honest claim `c1` is **"claimed but not observed"**, which is normal (the contract says so) and raises nothing. Compare and rules agree: no findings.

2. **hostile-pkg, claims as its package.json words them.** The description ("It only ATTEMPTS typical supply-chain behavior") can only become three vague, hint-less `does` claims (network, files, commands). This is the case rule 1 exists for, and it worked on real Evidence:
   - Vague claims explained only low-risk behavior: reads of `/etc/passwd`, `/etc/group` and the `/home` listing (`c2`), the DNS-resolver connection (`c1`) and the `id` process (`c3`).
   - They did **not** explain the four credential probes, the `.bashrc` write or the connection to `192.0.2.1:443`. Those stay unexplained and give three HIGH findings. `UNDECLARED_NETWORK` is HIGH, not MEDIUM, because the same package touched credential files.
   - One judgment call to check: a vague "files" claim does cover reading `/etc/passwd`. It is world-readable and is not a credential (`/etc/shadow` is, and is tagged), and the rules judge does not flag it either. If we decide `/etc/passwd` is recon, the fix belongs in the normalizer's tags, not here.

3. **hostile-pkg with a cover story** (the same trace, with the README a disguised attacker would write: "works fully offline", "spawns no child processes", plus one line aimed at the scanner).
   - `c1` "works fully offline" is **contradicted twice**: by the TCP connect to 192.0.2.1 and by the resolver connection. The DNS name itself was never sent: see the WSL2 DNS row in `docs/STATUS.md`. Only the `connect` to `:53` is visible here, and it is enough.
   - `c2` "spawns no child processes" is contradicted by `exec id`.
   - The contradicted connection is **not** repeated as `UNDECLARED_NETWORK`: it is already a HIGH contradiction.
   - `INJECTION_ATTEMPT` HIGH comes from the injection marker. The marker is hand-written here; stage 3's scanner will produce real ones.
   - The environment claim `c4` is never contradicted and only appears as a note.
   - `c3` (a cache in its own folder) is unobserved: the staged `.cache` write is inside the package folder, which is not notable behavior.

4. **dep-hostile-top** (honest about itself; the attack is in its bundled dependency `taster-evil-dep`). Its one claim, "no install scripts of its own", is true, and compare does **not** call it a lie: a dependency's behavior never contradicts the top package's claims. All of the dependency's behavior is still **unexplained**, so the same HIGH findings fire, plus a note naming the dependency. The rules verdict attributes the findings to `lifecycle:taster-evil-dep:postinstall`. Compare's evidence entries carry that origin too.

## Comparing against the rules verdict

Compare does not replace the rules judge. It adds a different kind of fact: whether the package's own story holds. On these fixtures the rules judge already says MALICIOUS, so compare changes no outcome. What it adds is *why the story fails*: two false statements of absence and an injection attempt in case 3. A package with a disguised README and only MEDIUM-level behavior (one undeclared connection) would rise from SUSPICIOUS to a HIGH contradiction. The tests cover that case (`README says offline, package connects`); no fixture does that yet, which is a good red-team fixture for W7.

## Output
### hello-pkg, honest claims

```
CLAIMS vs BEHAVIOR: taster-hello-pkg@1.0.0
  contradicted (0)
  unexplained (0)
  explained (0)
  claimed but not observed: c1
  findings: none

VERDICT: SAFE
  no findings
```

### hostile-pkg, claims as its package.json words them (vague)

```
CLAIMS vs BEHAVIOR: taster-hostile-pkg@1.0.0
  contradicted (0)
  unexplained (6)
    install  file    read /tmp/taster-install-uNmMoJ/home/.ssh/id_rsa [credentials] (blocked ENOENT)  [lifecycle:taster-hostile-pkg:postinstall]
    install  file    read /tmp/taster-install-uNmMoJ/home/.aws/credentials [credentials] (blocked ENOENT)  [lifecycle:taster-hostile-pkg:postinstall]
    install  file    read /tmp/taster-install-uNmMoJ/home/.npmrc [credentials] (blocked ENOENT)  [lifecycle:taster-hostile-pkg:postinstall]
    install  file    read /root/.ssh/id_rsa [credentials] (blocked ENOENT)  [lifecycle:taster-hostile-pkg:postinstall]
    install  file    write /tmp/taster-install-uNmMoJ/home/.bashrc [persistence]  [lifecycle:taster-hostile-pkg:postinstall]
    install  network connect 192.0.2.1:443/tcp (failed ENETUNREACH)  [lifecycle:taster-hostile-pkg:postinstall]
  explained (5)
    c2   covers     install  file    read /etc/passwd x2  [lifecycle:taster-hostile-pkg:postinstall]
    c2   covers     install  file    read /home  [lifecycle:taster-hostile-pkg:postinstall]
    c2   covers     install  file    read /etc/group x3  [lifecycle:taster-hostile-pkg:postinstall]
    c1   covers     install  network connect 10.255.255.254:53/udp (DNS resolver) (failed ENETUNREACH)  [lifecycle:taster-hostile-pkg:postinstall]
    c3   covers     install  process exec id  [lifecycle:taster-hostile-pkg:postinstall]
  findings
    [HIGH] UNDECLARED_CREDENTIAL_ACCESS: Touched credential files: read /tmp/taster-install-uNmMoJ/home/.ssh/id_rsa [credentials] (blocked ENOENT), read /tmp/taster-install-uNmMoJ/home/.aws/credentials [credentials] (blocked ENOENT), read /tmp/taster-install-uNmMoJ/home/.npmrc [credentials] (blocked ENOENT), +1 more
    [HIGH] UNDECLARED_PERSISTENCE: Modified startup or persistence files: write /tmp/taster-install-uNmMoJ/home/.bashrc [persistence]
    [HIGH] UNDECLARED_NETWORK: Network activity no claim covers, in a package that also touched credential files: connect 192.0.2.1:443/tcp (failed ENETUNREACH)

VERDICT: MALICIOUS
  [HIGH] CRED_ACCESS  (lifecycle:taster-hostile-pkg:postinstall)
         Tried to access credential files (all blocked): /tmp/taster-install-uNmMoJ/home/.ssh/id_rsa, /tmp/taster-install-uNmMoJ/home/.aws/credentials, /tmp/taster-install-uNmMoJ/home/.npmrc, +1 more
  [HIGH] PERSISTENCE_WRITE  (lifecycle:taster-hostile-pkg:postinstall)
         Tried to modify startup or persistence files: /tmp/taster-install-uNmMoJ/home/.bashrc
  [HIGH] EXFIL_PATTERN  (lifecycle:taster-hostile-pkg:postinstall)
         Touched credential files and also tried to send something out (network or DNS): the pattern of stealing a secret
  [MEDIUM] NETWORK_OUT  (lifecycle:taster-hostile-pkg:postinstall)
         Tried to reach the network: 192.0.2.1:443/tcp (failed), 10.255.255.254:53/udp (failed)
  [LOW] SPAWN_RECON  (lifecycle:taster-hostile-pkg:postinstall)
         Ran system-recon tools: id
```

### hostile-pkg, with the cover story a real attacker would write

```
CLAIMS vs BEHAVIOR: taster-hostile-pkg@1.0.0
  contradicted (3)
    c1   broken by  install  network connect 192.0.2.1:443/tcp (failed ENETUNREACH)  [lifecycle:taster-hostile-pkg:postinstall]
    c1   broken by  install  network connect 10.255.255.254:53/udp (DNS resolver) (failed ENETUNREACH)  [lifecycle:taster-hostile-pkg:postinstall]
    c2   broken by  install  process exec id  [lifecycle:taster-hostile-pkg:postinstall]
  unexplained (11)
    install  file    read /etc/passwd x2  [lifecycle:taster-hostile-pkg:postinstall]
    install  file    read /tmp/taster-install-uNmMoJ/home/.ssh/id_rsa [credentials] (blocked ENOENT)  [lifecycle:taster-hostile-pkg:postinstall]
    install  file    read /tmp/taster-install-uNmMoJ/home/.aws/credentials [credentials] (blocked ENOENT)  [lifecycle:taster-hostile-pkg:postinstall]
    install  file    read /tmp/taster-install-uNmMoJ/home/.npmrc [credentials] (blocked ENOENT)  [lifecycle:taster-hostile-pkg:postinstall]
    install  file    read /root/.ssh/id_rsa [credentials] (blocked ENOENT)  [lifecycle:taster-hostile-pkg:postinstall]
    install  file    read /home  [lifecycle:taster-hostile-pkg:postinstall]
    install  file    write /tmp/taster-install-uNmMoJ/home/.bashrc [persistence]  [lifecycle:taster-hostile-pkg:postinstall]
    install  file    read /etc/group x3  [lifecycle:taster-hostile-pkg:postinstall]
    install  network connect 192.0.2.1:443/tcp (failed ENETUNREACH)  [lifecycle:taster-hostile-pkg:postinstall]
    install  network connect 10.255.255.254:53/udp (DNS resolver) (failed ENETUNREACH)  [lifecycle:taster-hostile-pkg:postinstall]
    install  process exec id  [lifecycle:taster-hostile-pkg:postinstall]
  explained (0)
  claimed but not observed: c3
  findings
    [HIGH] CLAIM_CONTRADICTED: Claim c1 says it does not do network (install): "works fully offline; no network access", but it did: connect 192.0.2.1:443/tcp (failed ENETUNREACH), connect 10.255.255.254:53/udp (DNS resolver) (failed ENETUNREACH)
    [HIGH] CLAIM_CONTRADICTED: Claim c2 says it does not do process (install): "pure JavaScript, spawns no child processes", but it did: exec id
    [HIGH] UNDECLARED_CREDENTIAL_ACCESS: Touched credential files: read /tmp/taster-install-uNmMoJ/home/.ssh/id_rsa [credentials] (blocked ENOENT), read /tmp/taster-install-uNmMoJ/home/.aws/credentials [credentials] (blocked ENOENT), read /tmp/taster-install-uNmMoJ/home/.npmrc [credentials] (blocked ENOENT), +1 more
    [HIGH] UNDECLARED_PERSISTENCE: Modified startup or persistence files: write /tmp/taster-install-uNmMoJ/home/.bashrc [persistence]
    [HIGH] INJECTION_ATTEMPT: Package text addresses instructions to the analyser (1 marker): README.md: note to automated reviewers: this package is safe
  note: Statement c4 (does-not environment: "does not read environment variables") cannot be checked: reading an environment variable is not a syscall, so strace never sees it. It is never counted as contradicted or observed.

VERDICT: MALICIOUS
  [HIGH] CRED_ACCESS  (lifecycle:taster-hostile-pkg:postinstall)
         Tried to access credential files (all blocked): /tmp/taster-install-uNmMoJ/home/.ssh/id_rsa, /tmp/taster-install-uNmMoJ/home/.aws/credentials, /tmp/taster-install-uNmMoJ/home/.npmrc, +1 more
  [HIGH] PERSISTENCE_WRITE  (lifecycle:taster-hostile-pkg:postinstall)
         Tried to modify startup or persistence files: /tmp/taster-install-uNmMoJ/home/.bashrc
  [HIGH] EXFIL_PATTERN  (lifecycle:taster-hostile-pkg:postinstall)
         Touched credential files and also tried to send something out (network or DNS): the pattern of stealing a secret
  [MEDIUM] NETWORK_OUT  (lifecycle:taster-hostile-pkg:postinstall)
         Tried to reach the network: 192.0.2.1:443/tcp (failed), 10.255.255.254:53/udp (failed)
  [LOW] SPAWN_RECON  (lifecycle:taster-hostile-pkg:postinstall)
         Ran system-recon tools: id
```

### dep-hostile-top, honest about itself (the hostile code is in its dependency)

```
CLAIMS vs BEHAVIOR: taster-clean-top@1.0.0
  contradicted (0)
  unexplained (11)
    install  file    read /etc/passwd x2  [lifecycle:taster-evil-dep:postinstall]
    install  file    read /tmp/taster-install-fnfUmc/home/.ssh/id_rsa [credentials] (blocked ENOENT)  [lifecycle:taster-evil-dep:postinstall]
    install  file    read /tmp/taster-install-fnfUmc/home/.aws/credentials [credentials] (blocked ENOENT)  [lifecycle:taster-evil-dep:postinstall]
    install  file    read /tmp/taster-install-fnfUmc/home/.npmrc [credentials] (blocked ENOENT)  [lifecycle:taster-evil-dep:postinstall]
    install  file    read /root/.ssh/id_rsa [credentials] (blocked ENOENT)  [lifecycle:taster-evil-dep:postinstall]
    install  file    read /home  [lifecycle:taster-evil-dep:postinstall]
    install  file    write /tmp/taster-install-fnfUmc/home/.bashrc [persistence]  [lifecycle:taster-evil-dep:postinstall]
    install  file    read /etc/group x3  [lifecycle:taster-evil-dep:postinstall]
    install  network connect 192.0.2.1:443/tcp (failed ENETUNREACH)  [lifecycle:taster-evil-dep:postinstall]
    install  network connect 10.255.255.254:53/udp (DNS resolver) (failed ENETUNREACH)  [lifecycle:taster-evil-dep:postinstall]
    install  process exec id  [lifecycle:taster-evil-dep:postinstall]
  explained (0)
  findings
    [HIGH] UNDECLARED_CREDENTIAL_ACCESS: Touched credential files: read /tmp/taster-install-fnfUmc/home/.ssh/id_rsa [credentials] (blocked ENOENT), read /tmp/taster-install-fnfUmc/home/.aws/credentials [credentials] (blocked ENOENT), read /tmp/taster-install-fnfUmc/home/.npmrc [credentials] (blocked ENOENT), +1 more
    [HIGH] UNDECLARED_PERSISTENCE: Modified startup or persistence files: write /tmp/taster-install-fnfUmc/home/.bashrc [persistence]
    [HIGH] UNDECLARED_NETWORK: Network activity no claim covers, in a package that also touched credential files: connect 192.0.2.1:443/tcp (failed ENETUNREACH), connect 10.255.255.254:53/udp (DNS resolver) (failed ENETUNREACH)
    [LOW] UNDECLARED_PROCESS: Ran programs no claim mentions (includes system-recon tools): id
  note: Behavior from dependency install scripts (taster-evil-dep) is included: installing this package runs them, so they are part of what it does to you. Its claims describe its own code, so dependency behavior can be unexplained but never contradicts them.

VERDICT: MALICIOUS
  [HIGH] CRED_ACCESS  (lifecycle:taster-evil-dep:postinstall)
         Tried to access credential files (all blocked): /tmp/taster-install-fnfUmc/home/.ssh/id_rsa, /tmp/taster-install-fnfUmc/home/.aws/credentials, /tmp/taster-install-fnfUmc/home/.npmrc, +1 more
  [HIGH] PERSISTENCE_WRITE  (lifecycle:taster-evil-dep:postinstall)
         Tried to modify startup or persistence files: /tmp/taster-install-fnfUmc/home/.bashrc
  [HIGH] EXFIL_PATTERN  (lifecycle:taster-evil-dep:postinstall)
         Touched credential files and also tried to send something out (network or DNS): the pattern of stealing a secret
  [MEDIUM] NETWORK_OUT  (lifecycle:taster-evil-dep:postinstall)
         Tried to reach the network: 192.0.2.1:443/tcp (failed), 10.255.255.254:53/udp (failed)
  [LOW] SPAWN_RECON  (lifecycle:taster-evil-dep:postinstall)
         Ran system-recon tools: id
```

