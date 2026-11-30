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
npm link            # allows user to call 'taster check [dir]' directly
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

`taster check` installs the project's **whole dependency tree** inside the sandbox, with install scripts turned on and traced, then judges what those scripts did. Your machine never runs any of it.

1. **Pin.** Uses the project's `package-lock.json` (or resolves one with `npm install --package-lock-only`, which runs nothing).
2. **Download.** `npm cache add` fetches every tarball into a scratch cache, checked against the lockfile's integrity hashes. Nothing is unpacked or run.
3. **Install in the sandbox.** `npm ci --offline` inside MXC, with no network, with only `package.json` and the lockfile copied in (never `.npmrc` or `.env`). Every install script runs under strace.
4. **Judge.** The same normalizer and rules as the demos. Each finding names the package and script responsible.

| Exit code | Result | Meaning |
|---|---|---|
| 0 | `PASS` | nothing suspicious ran at install time |
| 1 | `BLOCKED` | a dependency did something malicious |
| 2 | `REVIEW` | suspicious behavior; read the findings |
| 3 | `FAILED` | the check could not finish, so this is **not** a pass |

**What you see.** A short summary: one line per step (`[1/6] ...`, so you can tell it is working and which step is slow), what was checked, and, if anything is wrong, which package did what in plain words, what to do next, and three closing lines: `TASTER` (the rules and the sandbox runs), `JEV` (the learned judge; `~` means advisory, it does not decide) and `VERDICT` (what the exit code reports). A blocked run looks like this:

```
taster-evil-dep@1.0.0  (its postinstall script)
  - tried to read credential files: ~/.ssh/id_rsa, ~/.aws/credentials, ~/.npmrc
  - tried to change a startup file: ~/.bashrc
  - tried to connect out: 192.0.2.1:443/tcp (blocked by the sandbox)
The other 19 packages looked fine.

Next: remove taster-evil-dep from the project (npm ls taster-evil-dep shows what pulls it in), then run taster check again.

TASTER   BLOCKED  rules and sandbox runs: a dependency behaved maliciously
JEV      BLOCK~   learned judge, advisory (does not decide): taster-evil-dep@1.0.0
VERDICT  BLOCKED  Do not install.
```

Nothing that changed the outcome is left out of the summary; only detail that did not (minor notes, clean packages, the per-package table) is behind `-v`. `--json` is unchanged and always holds everything.

**Beyond the install.** After the install, `taster check` reads each package's metadata and claims, then loads and calls each **direct** dependency inside the sandbox (a deterministic program, and a model-written one when an API key is available) and compares what it did with what it says it does.

| Option | Effect |
|---|---|
| `--no-llm` | no model: nothing is sent to an API; static claims and template test programs only |
| `--fast` | install-time check only; skip the exercise |
| `--deep` | model-written claims for every installed package, not only direct and scripted ones |
| `--env-variants` | also load each direct dependency with `NODE_ENV=production` |
| `-v` | everything: each run live, the per-package table and detail, the model's test program |
| `--json` | machine-readable result only |

**Jev (the learned judge) is advisory for now.** The table's `JEV` column shows what it would decide (`ALLOW~`, `REVIEW~`, `BLOCK~`; `~` means it does not decide), and `--json` carries the full result, but the result comes from the rules until Jev's weights are trained on real labeled runs (`docs/design-jev.md`). `npm run demo:jev` runs one fixture through both the rules and Jev.

The model is **on by default when an API key is available**, and the first line of the output says so. Package files are sent to the API; use `--no-llm` to keep everything on your machine. An unknown option is an error.

Try it on the demo project in [`examples/mandelbrot`](examples/mandelbrot/README.md):
```bash
npm run demo:check           # the Mandelbrot project: PASS (esbuild's postinstall is traced and judged SAFE)
npm run demo:check-hostile   # the same project plus a clean-looking package with a hostile dependency: BLOCKED
```
**Limits today:** only direct dependencies are exercised, with made-up arguments, and only `NODE_ENV=production` is tried as a variant; time- or host-gated behavior can stay hidden (`docs/STATUS.md` lists them). Git and workspace (`link`) dependencies are refused with a clear message; downloads use the public registry and ignore your `~/.npmrc`.

## Notes
- WSL: clone into the Linux filesystem (`~/`), not `/mnt/c/`.
- WSL with several distros: starting a new Ubuntu 24.04 distro can unregister Windows interop for all of them (`wsl.exe: Exec format error`). Fix it with `echo ':WSLInterop:M::MZ::/init:PF' | sudo tee /proc/sys/fs/binfmt_misc/register`, and keep it fixed by putting that line in `/usr/lib/binfmt.d/WSLInterop.conf` inside the new distro.
- API keys go in `.env` (copy `.env.example`). Never commit `.env`.
- Malicious samples are **not** stored in the repo. `datasets/` holds only names, versions and hashes.
