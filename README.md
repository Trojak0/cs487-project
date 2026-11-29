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

## Notes
- WSL: clone into the Linux filesystem (`~/`), not `/mnt/c/`.
- API keys go in `.env` (copy `.env.example`). Never commit `.env`.
- Malicious samples are **not** stored in the repo. `datasets/` holds only names, versions and hashes.
