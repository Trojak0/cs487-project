// Stage 1 (Install): the contract between "get the package" and everything after it.
// Plain JSDoc typedefs, because the repo is plain JS. Nothing to import at runtime.

/**
 * Where the package comes from.
 *  - registry: a name (and optional version) from npm. Needs the egress proxy (not built yet).
 *  - tarball:  a local .tgz. This is how dataset samples are fed in, since removed
 *              malicious packages can no longer be fetched from npm.
 * @typedef {{ kind: 'registry', name: string, version?: string }
 *         | { kind: 'tarball', path: string }} PackageSource
 */

/**
 * @typedef {Object} InstallRequest
 * @property {PackageSource} source
 * @property {number} [timeoutMs]   Kill the install after this long. Default 120000.
 * @property {boolean} [trace]      Record the install with strace. Default true.
 * @property {'scripts'|'all'} [traceScope]  'scripts' (default) records only install scripts, at near-native npm speed.
 *           'all' records everything npm does too (slower, catches npm-side behavior such as tar extraction).
 * @property {boolean} [seccompBpf] Use strace --seccomp-bpf (about 1.65x faster, same evidence). Default true.
 */

/**
 * One package found in the installed tree (the package itself plus its dependencies).
 * @typedef {{ name: string, version: string }} InstalledPackage
 */

/**
 * Install-time scripts the package declares. These are what we are here to watch:
 * npm runs them automatically, before any code is ever imported.
 * @typedef {{ preinstall: string|null, install: string|null, postinstall: string|null }} LifecycleScripts
 */

/**
 * One install script that actually ran, as reported by npm itself. Unlike `lifecycle` (the top package's
 * declared scripts), this includes scripts of dependencies, which npm also runs.
 * `pid` is the script's root process in the trace. package/event are null if that information was lost.
 * @typedef {{ pid: number, package: string|null, event: string|null }} ScriptRun
 */

/**
 * @typedef {Object} InstallResult
 * @property {{ name: string, version: string, sha256: string }} package
 *           What was actually installed. sha256 is of the tarball, matching how datasets/ records samples.
 * @property {string} installDir          Directory holding node_modules/ (the whole dependency tree).
 * @property {Object} manifest            The installed package's own package.json, as parsed.
 * @property {LifecycleScripts} lifecycle   What the installed (top) package DECLARES. Dependencies' scripts are not here.
 * @property {ScriptRun[]} scriptsRun       What actually RAN, dependencies included. Filled for traceScope 'scripts'
 *           only; empty for 'all' or when tracing is off.
 * @property {InstalledPackage[]} installedPackages   Every package npm put on disk.
 * @property {{ exitCode: number, durationMs: number, timedOut: boolean }} run
 * @property {{ stdout: string, stderr: string }} output   Truncated to 64 KB each.
 * @property {string[]} warnings          Sandbox warnings reported by MXC.
 * @property {Array} network              Connection attempts. Always empty for now (network is fully denied).
 * @property {string|null} trace          Path to the raw strace log (process, file and network syscalls),
 *           or null when tracing was off. Stage 6 (normalize) turns it into structured evidence.
 * @property {string} [error]             Set when the install or the sandbox itself failed.
 */

export {};
