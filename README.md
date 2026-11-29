# TASTER — Tracing and Sandboxed Testing of External Repositories

## Supported platforms

| Platform | Sandbox backend | Requirement |
|---|---|---|
| Windows 11 + WSL2 | bubblewrap | **Ubuntu 22.04 or newer** (24.04 recommended) |
| Linux (native) | bubblewrap | Ubuntu 22.04+ or any distro with glibc ≥ 2.34 |
| macOS | Seatbelt (built in) | **Apple Silicon (M1+)**, macOS 11+ |

Not supported: Ubuntu 20.04 (glibc, gcc and bubblewrap are too old) and Intel Macs (the SDK ships no x64 macOS library).

## Setup

### 1. Prerequisites

**WSL2 / Linux**
```bash
lsb_release -rs     # 22.04 or newer
uname -r            # WSL only: should contain "WSL2"
```
Everything a bare Ubuntu 24.04 install (desktop, server or VM) needs, in one command:
```bash
sudo apt update && sudo apt install -y \
  ca-certificates curl git build-essential python3 \
  bubblewrap strace \
  unzip zip
```

| Package | Why TASTER needs it |
|---|---|
| `ca-certificates`, `curl` | download nvm and Node (step 2) |
| `git` | clone this repo; the evaluation reads a pinned clone of the Datadog dataset |
| `build-essential`, `python3` | the MXC SDK's native modules (`node-pty`, `koffi`) are compiled if no prebuilt binary fits; the test suite also uses `python3` |
| `bubblewrap` | the sandbox every install runs inside (`npm run check`) |
| `strace` | records what an install does; **without it, the demos can't see anything** |
| `unzip` | the evaluation fetcher opens the dataset's sample ZIPs (`test/fetch.test.js` fails without it) |
| `zip` | optional: one fetcher test that builds an encrypted ZIP (it skips itself without `zip`) |

Check the versions:
```bash
bwrap --version     # 0.5.0 or newer
strace --version
unzip -v | head -1
```
On **Ubuntu 24.04 outside WSL**, also follow the AppArmor step under step 4, or the sandbox won't start.

**macOS**
```bash
xcode-select --install   # provides git, curl, compilers
```

If you have conda, turn off auto-activation so it doesn't shadow your Node or Python: `conda config --set auto_activate_base false`

### 2. Node.js 24+ (via nvm)
```bash
curl -o- https://raw.githubusercontent.com/nvm-sh/nvm/v0.40.3/install.sh | bash
export NVM_DIR="$HOME/.nvm" && . "$NVM_DIR/nvm.sh"   # load nvm in this terminal
nvm install 24 && nvm alias default 24
node -v             # v24.x
```

### 3. Clone and install
```bash
git clone https://github.com/Trojak0/cs487-project.git
cd cs487-project
nvm use             # reads .nvmrc
npm install         # installs @microsoft/mxc-sdk
```

### 4. Verify the sandbox
```bash
npm run check       # prints "hello from inside MXC"
```
If it fails, the error message names the missing requirement.

Then run the tests and the demos:
```bash
npm test                  # all pass; a few skip themselves if strace or zip is missing
npm run demo:install      # VERDICT: SAFE
npm run demo:hostile      # VERDICT: MALICIOUS, six findings
npm run demo:dep-hostile  # VERDICT: MALICIOUS, findings blamed on taster-evil-dep
```

#### Ubuntu 24.04 (native or VM): allow bubblewrap to use user namespaces

Ubuntu 24.04 restricts unprivileged user namespaces through AppArmor. Without an exception, `npm run check` fails with:

```
bwrap: loopback: Failed RTM_NEWADDR: Operation not permitted
```

Fix it with a narrow profile that only applies to `bwrap` (it persists across reboots):
```bash
sudo tee /etc/apparmor.d/bwrap > /dev/null <<'EOF'
abi <abi/4.0>,
include <tunables/global>

profile bwrap /usr/bin/bwrap flags=(unconfined) {
  userns,

  include if exists <local/bwrap>
}
EOF
sudo apparmor_parser -r /etc/apparmor.d/bwrap
```
WSL2 runs Microsoft's kernel and normally does not need this.

## Check a project before installing it: `taster check`

```bash
npm link                     # once, from this repo: puts `taster` on your PATH
cd path/to/your-project
taster check && npm ci       # install only if the check passes
```

`taster check` installs the project's **whole dependency tree** inside the sandbox, with install scripts turned on and traced, then loads and calls each direct dependency in the same sandbox, and judges everything it saw. Your machine never runs any of it.

1. **Pin and download (host, nothing runs).** Uses the project's `package-lock.json` (or resolves one with `npm install --package-lock-only`); `npm cache add` fetches every tarball into a scratch cache, checked against the lockfile's integrity hashes.
2. **Install in the sandbox.** `npm ci --offline` inside MXC, with no network, with only `package.json` and the lockfile copied in (never `.npmrc` or `.env`). Every install script runs under strace, and the rules judge what it did.
3. **Metadata** of every installed package: typosquats, a `bin` that shadows `git`, suspicious install-script text.
4. **Claims:** what each package says it does (Claude reads its README and code for direct dependencies and packages whose install script ran; a deterministic extractor for the rest).
5. **Exercise** each direct dependency, traced: `require()` it, then call its API (a template program, plus one Claude writes from the README).
6. **Compare** each package's claims with what it actually did ("works offline", then connects: `CLAIM_CONTRADICTED`).
7. **Jev**, a learned judge with a calibrated probability, with the explainable rules as its floor. Its weights are a placeholder until there is labeled real data, so today it can only agree with the rules or ask for review.

| Exit code | Result | Meaning |
|---|---|---|
| 0 | `PASS` | nothing suspicious at install time or on `require()` |
| 1 | `BLOCKED` | a dependency did something malicious (rules MALICIOUS, at install or in an exercise run) |
| 2 | `REVIEW` | a person should read the findings (suspicious behavior, a broken claim, an injection attempt, a Jev review) |
| 3 | `FAILED` | the check could not finish, so this is **not** a pass |

| Flag | Effect |
|---|---|
| `--json` | machine-readable result with every stage's output |
| `--no-llm` | no model calls: static claims and template programs only (also the default without `ANTHROPIC_API_KEY`) |
| `--fast` | skip the exercise runs: install-time check only |
| `--deep` | Claude-extracted claims for every installed package |
| `--env-variants` | also load each direct dependency with `NODE_ENV=production` (catches payloads that wait for production; one more sandboxed run, about 1 s, per direct dependency) |

Try it on the demo project in [`examples/mandelbrot`](examples/mandelbrot/README.md):
```bash
npm run demo:check             # the Mandelbrot project: PASS
npm run demo:check-hostile     # + a clean-looking package with a hostile dependency: BLOCKED (install-time rules)
npm run demo:check-require     # + a package that attacks only when require()d: install-time SAFE, BLOCKED by the exercise run
npm run demo:check-injection   # + a package whose README lies "offline" and talks to the analyser: REVIEW
```
Pass flags through with `--`, e.g. `npm run demo:check-require -- --no-llm`.

What a finding looks like (from `demo:check-require`, abridged; full runs in [`docs/live-runs/e2e.md`](docs/live-runs/e2e.md)):
```
PACKAGE                              INSTALL  EXERCISE       META  CLAIMS/CMP  JEV p
chalk@6.0.1 (dep)                    -        SAFE/SAFE+llm  ok    llm ok      ALLOW 0.44
esbuild@0.28.2 (dev)                 SAFE     SAFE/SUSP+llm  ok    llm MED     ALLOW 0.00
taster-require-time-pkg@1.0.0 (dep)  -        MAL/MAL+llm    LOW   llm HIGH    BLOCK 1.00

taster-require-time-pkg@1.0.0  dependencies
  exercise   load run (require): MALICIOUS
             [HIGH] CRED_ACCESS: Tried to access credential files (all blocked): .../home/.ssh/id_rsa, .../home/.aws/credentials
             [HIGH] EXFIL_PATTERN: Touched credential files and also tried to send something out (network or DNS)
Why:
  BLOCKED  stage exercise taster-require-time-pkg@1.0.0: load run (require) judged MALICIOUS by the rules (CRED_ACCESS, EXFIL_PATTERN, NETWORK_OUT)

RESULT: BLOCKED  a dependency behaved maliciously. Do not install.
```
A run on Mandelbrot takes about 45 s and 2-3 cents of Haiku (23 s and nothing with `--no-llm`); most of the time is the sandboxed exercise runs.

**Limits today:** only direct dependencies are exercised, with made-up arguments, so behavior gated on time, environment, arguments or sandbox detection can stay hidden; an exercise API run's MEDIUM findings (a server listening, a connection) are reported but do not change the outcome by themselves; the Jev model is a placeholder; git and workspace (`link`) dependencies are refused with a clear message; downloads use the public registry and ignore your `~/.npmrc`. Design and reasoning: [`docs/design-taster-check.md`](docs/design-taster-check.md).

## Notes
- WSL: clone into the Linux filesystem (`~/`), not `/mnt/c/`.
- WSL with several distros: starting a new Ubuntu 24.04 distro can unregister Windows interop for all of them (`wsl.exe: Exec format error`). Fix it with `echo ':WSLInterop:M::MZ::/init:PF' | sudo tee /proc/sys/fs/binfmt_misc/register`, and keep it fixed by putting that line in `/usr/lib/binfmt.d/WSLInterop.conf` inside the new distro.
- API keys go in `.env` (copy `.env.example`). Never commit `.env`.
- Malicious samples are **not** stored in the repo. `datasets/` holds only names, versions and hashes.
