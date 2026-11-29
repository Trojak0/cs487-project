// Stage 1, project source: get a whole project ready to `npm ci` inside the sandbox, with no network there.
//
// The sandbox has no network (by design; see CLAUDE.md), so a project cannot download its dependencies
// inside it. Instead, on the host:
//   1. Pin the dependency tree in a lockfile. `npm install --package-lock-only` resolves versions from the
//      registry and writes package-lock.json. It never extracts a package or runs a script.
//   2. Download every tarball the lockfile names into a scratch npm cache with `npm cache add`. That only
//      stores the compressed tarball, checked against the lockfile's integrity hash. Nothing is extracted
//      and nothing runs. (This is the same safety level as `npm pack`, which CLAUDE.md already allows.)
// Then the sandbox runs `npm ci --offline` against that cache, with install scripts ON and traced. One sandbox
// run covers the whole tree, which is exactly what `npm i` would have done on the developer's machine.
//
// Why the lockfile matters beyond the sandbox: it records an integrity hash for every package. A later
// `npm ci` on the host installs those exact bytes, so what TASTER checked is what the developer gets.
import { execFileSync } from 'node:child_process';
import { copyFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, isAbsolute, join, normalize, relative, resolve, sep } from 'node:path';

const readJson = (path) => JSON.parse(readFileSync(path, 'utf8'));

/** Does this machine's C library match a lockfile `libc` field? npm uses the same two names. */
function hostLibc() {
  if (process.platform !== 'linux') return null;
  return process.report?.getReport?.().header?.glibcVersionRuntime ? 'glibc' : 'musl';
}

/** npm's os/cpu/libc fields: a list of allowed values, where "!x" excludes x. */
function matches(list, value) {
  if (!Array.isArray(list) || list.length === 0 || value == null) return true;
  if (list.includes(`!${value}`)) return false;
  const positives = list.filter((v) => !v.startsWith('!'));
  return positives.length === 0 || positives.includes(value);
}

/**
 * Read a lockfile and decide what has to be fetched for an offline install on this machine.
 * Pure function: no I/O, so it is easy to test against hand-written lockfiles.
 *
 * @param {Object} lock  parsed package-lock.json (lockfileVersion 2 or 3)
 * @param {{ platform?: string, arch?: string, libc?: string|null }} [host]
 * @returns {{ downloads: {name: string, url: string, integrity: string}[],
 *             localTarballs: string[], skipped: string[], unsupported: string[] }}
 *   downloads:     registry tarballs to put in the cache
 *   localTarballs: `file:` tarballs, as paths relative to the project, to copy in
 *   skipped:       optional packages for another platform (npm ci skips them too)
 *   unsupported:   entries we cannot install offline; the caller must refuse, not ignore them
 */
export function planProjectFetch(lock, host = {}) {
  const platform = host.platform ?? process.platform;
  const arch = host.arch ?? process.arch;
  const libc = host.libc === undefined ? hostLibc() : host.libc;
  const out = { downloads: [], localTarballs: [], skipped: [], unsupported: [] };

  if (!lock || typeof lock.packages !== 'object') {
    out.unsupported.push('package-lock.json has no "packages" section (lockfileVersion 1 is too old; run npm install --package-lock-only with npm 7 or newer)');
    return out;
  }
  for (const [key, entry] of Object.entries(lock.packages)) {
    if (key === '') continue;                       // the project itself
    if (entry.inBundle) continue;                   // ships inside its parent's tarball
    const name = entry.name ?? key.slice(key.lastIndexOf('node_modules/') + 'node_modules/'.length);
    if (!matches(entry.os, platform) || !matches(entry.cpu, arch) || !matches(entry.libc, libc)) {
      if (entry.optional) { out.skipped.push(name); continue; }
      out.unsupported.push(`${name}: not installable on ${platform}/${arch} and not optional`);
      continue;
    }
    if (entry.link) { out.unsupported.push(`${name}: linked directory (workspace or file: folder) is not supported yet`); continue; }
    const resolved = entry.resolved ?? '';
    if (/^https?:\/\//.test(resolved)) {
      if (!entry.integrity) { out.unsupported.push(`${name}: no integrity hash in the lockfile`); continue; }
      out.downloads.push({ name, url: resolved, integrity: entry.integrity });
    } else if (resolved.startsWith('file:') && /\.(tgz|tar\.gz)$/.test(resolved)) {
      out.localTarballs.push(resolved.slice('file:'.length));
    } else {
      out.unsupported.push(`${name}: source "${resolved || 'none'}" is not supported (registry and file: tarballs only)`);
    }
  }
  return out;
}

/** `file:` tarball specs declared in a package.json, as paths relative to the project. */
export function declaredLocalTarballs(manifest) {
  const specs = ['dependencies', 'devDependencies', 'optionalDependencies']
    .flatMap((k) => Object.values(manifest[k] ?? {}));
  return specs.filter((v) => typeof v === 'string' && v.startsWith('file:') && /\.(tgz|tar\.gz)$/.test(v))
    .map((v) => v.slice('file:'.length));
}

/** Copy one file: tarball into the install directory at the same relative path. */
function copyLocalTarball(projectDir, installDir, rel) {
  // A file: tarball must sit inside the project. Anything else would make us copy arbitrary host files.
  const from = resolve(projectDir, rel);
  const back = relative(projectDir, from);
  if (isAbsolute(rel) || back.startsWith('..') || back.split(sep).includes('..')) {
    throw new Error(`file: dependency ${rel} is outside the project directory`);
  }
  const to = join(installDir, normalize(back));
  mkdirSync(dirname(to), { recursive: true });
  copyFileSync(from, to);
}

/**
 * Host side of a project install: copy the manifest and lockfile into the sandbox's install directory and
 * fill the scratch npm cache. Never runs package code.
 *
 * @param {{ projectDir: string, installDir: string, cacheDir: string, npm: (args: string[], cwd: string) => void }} p
 *        `npm` runs the same npm the sandbox will use, with the scratch cache.
 * @returns {{ lockGenerated: boolean, plan: ReturnType<typeof planProjectFetch>, notes: string[] }}
 */
export function prepareProject({ projectDir, installDir, cacheDir, npm }) {
  const manifestPath = join(projectDir, 'package.json');
  if (!existsSync(manifestPath)) throw new Error(`no package.json in ${projectDir}`);
  readJson(manifestPath); // fail early on a broken manifest
  copyFileSync(manifestPath, join(installDir, 'package.json'));

  // Only package.json and the lockfile go in. Not the project's .npmrc (it can hold registry tokens) and not
  // .env or source files: the install must not hand a hostile script anything worth stealing.
  const notes = [];
  const lockPath = join(projectDir, 'package-lock.json');
  let lockGenerated = false;
  if (existsSync(lockPath)) {
    copyFileSync(lockPath, join(installDir, 'package-lock.json'));
  } else {
    // npm needs the project's own file: tarballs on disk to resolve them, so they go in first.
    for (const rel of declaredLocalTarballs(readJson(manifestPath))) copyLocalTarball(projectDir, installDir, rel);
    npm(['install', '--package-lock-only', '--ignore-scripts', '--no-audit', '--no-fund'], installDir);
    lockGenerated = true;
    notes.push('no package-lock.json: versions were resolved just now; commit a lockfile so npm installs exactly what was checked');
  }

  const plan = planProjectFetch(readJson(join(installDir, 'package-lock.json')));
  if (plan.unsupported.length) throw new Error(`cannot install this project offline:\n  ${plan.unsupported.join('\n  ')}`);

  for (const rel of plan.localTarballs) copyLocalTarball(projectDir, installDir, rel);

  // `npm cache add` verifies each download against the lockfile's integrity hash as it stores it.
  // Batched, because one npm start-up per package is slow on big trees.
  const BATCH = 50;
  for (let i = 0; i < plan.downloads.length; i += BATCH) {
    npm(['cache', 'add', ...plan.downloads.slice(i, i + BATCH).map((d) => d.url)], installDir);
  }
  writeFileSync(join(cacheDir, '.taster-prefetched'), `${plan.downloads.length}\n`);
  return { lockGenerated, plan, notes };
}

/** Run npm (the same CLI the sandbox uses) on the host with a given cache. Scripts can't run: no command here runs them. */
export function hostNpm({ nodeBin, npmCli, cacheDir, homeDir }) {
  return (args, cwd) => {
    execFileSync(nodeBin, [npmCli, ...args], {
      cwd,
      stdio: ['ignore', 'pipe', 'pipe'],
      maxBuffer: 1 << 26,
      env: { ...process.env, npm_config_cache: cacheDir, HOME: homeDir, npm_config_update_notifier: 'false' },
    });
  };
}
