// Stage 1 (Install): run `npm install` for one package inside an MXC sandbox and report what happened.
//
// Why scripts are ENABLED here: real supply chain attacks usually fire from a postinstall script,
// before any code is imported. A scanner that installs with --ignore-scripts would never see them.
// That is only safe because the whole install runs inside the sandbox.
//
// npm 11 blocks dependency install scripts by default (the allowScripts policy), so a plain
// `npm install` silently skips the very scripts we want to observe. --dangerously-allow-all-scripts
// bypasses that policy for the package AND its dependencies. Normally a discouraged flag; here it is
// the whole point, because the sandbox is the safety boundary and not npm's approval list.
// --foreground-scripts makes npm print each script's output (it hides it unless the script fails),
// so what a postinstall says lands in the result's output as evidence.
import { createHash } from 'node:crypto';
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join } from 'node:path';
import { getPlatformSupport, run } from '@microsoft/mxc-sdk/v1';
import { mergeTraceFiles } from '../trace/merge.js';
import { readRegularFile } from '../trace/safe-read.js';
import { hostNpm, prepareProject } from './project.js';
import { buildScriptShellWrapper, buildStraceCommand } from '../trace/strace.js';

const DEFAULT_TIMEOUT_MS = 120_000;
const MAX_OUTPUT_BYTES = 64 * 1024;

/** @typedef {import('./types.js').InstallRequest} InstallRequest */
/** @typedef {import('./types.js').InstallResult} InstallResult */

const truncate = (s) => (s.length > MAX_OUTPUT_BYTES ? s.slice(0, MAX_OUTPUT_BYTES) + '\n[truncated]' : s);
// RT-10: every use is after the install ran, in a tree the scripts could write to: no symlinks, no FIFOs.
const readJson = (path) => JSON.parse(readRegularFile(path, { maxBytes: 5_000_000 }));

/** Walk node_modules (including @scoped dirs) and list every package npm put on disk. */
function listInstalledPackages(installDir) {
  const root = join(installDir, 'node_modules');
  const found = [];
  const visit = (dir) => {
    let entries;
    try { entries = readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      if (!e.isDirectory() || e.name.startsWith('.')) continue;
      if (e.name.startsWith('@')) { visit(join(dir, e.name)); continue; }
      try {
        const m = readJson(join(dir, e.name, 'package.json'));
        found.push({ name: m.name ?? e.name, version: m.version ?? '0.0.0' });
        visit(join(dir, e.name, 'node_modules')); // nested copies of dependencies
      } catch { /* not a package directory */ }
    }
  };
  visit(root);
  return found;
}

/**
 * @param {InstallRequest} request
 * @returns {Promise<InstallResult>}
 */
export async function installPackage(request) {
  const { source, timeoutMs = DEFAULT_TIMEOUT_MS, trace = true, seccompBpf = true, traceScope = 'scripts' } = request;

  if (source.kind === 'registry') {
    throw new Error('registry installs need the egress proxy, which is not built yet; use a tarball source');
  }
  if (source.kind !== 'tarball' && source.kind !== 'project') throw new Error(`unknown source kind: ${source.kind}`);

  const support = getPlatformSupport();
  if (!support.isSupported) throw new Error(`MXC sandbox unavailable: ${support.reason}`);

  // Everything the install touches lives under one scratch directory, which is the ONLY writable path.
  const workDir = mkdtempSync(join(tmpdir(), 'taster-install-'));
  const installDir = join(workDir, 'install');
  const homeDir = join(workDir, 'home');
  const cacheDir = join(workDir, 'cache');
  const inputDir = join(workDir, 'input');
  const traceDir = join(workDir, 'trace');
  for (const d of [installDir, homeDir, cacheDir, inputDir, traceDir]) mkdirSync(d);
  const traceFile = join(traceDir, 'strace.log');

  // Run the same node and npm that is running us. nvm keeps them under <prefix>/bin and <prefix>/lib.
  const nodeBin = process.execPath;
  const prefix = dirname(dirname(nodeBin));
  const npmCli = join(prefix, 'lib', 'node_modules', 'npm', 'bin', 'npm-cli.js');

  let sha256;
  let npmVerb;
  const notes = [];
  if (source.kind === 'tarball') {
    // Copy the tarball in so the sandbox only needs access to the scratch directory.
    const tarballPath = join(inputDir, basename(source.path));
    copyFileSync(source.path, tarballPath);
    sha256 = createHash('sha256').update(readFileSync(tarballPath)).digest('hex');
    writeFileSync(join(installDir, 'package.json'), JSON.stringify({ name: 'taster-sandbox', private: true }));
    npmVerb = `install "${tarballPath}"`;
  } else {
    // A whole project: pin and download its tree on the host (no scripts, no extraction; see project.js),
    // then `npm ci --offline` inside the sandbox. A failure here is thrown: we must not judge a tree we
    // could not install.
    const prepared = prepareProject({
      projectDir: source.dir, installDir, cacheDir, npm: hostNpm({ nodeBin, npmCli, cacheDir, homeDir }),
    });
    notes.push(...prepared.notes);
    sha256 = createHash('sha256').update(readFileSync(join(installDir, 'package-lock.json'))).digest('hex');
    npmVerb = 'ci --offline';
  }

  const scriptsOnly = trace && traceScope === 'scripts';
  let shellFlag = '';
  if (scriptsOnly) {
    // npm runs each lifecycle script as `<script-shell> -c <script>`. Hand it a wrapper that runs the
    // script under strace, so npm itself runs at full speed and only the scripts are recorded.
    const binDir = join(workDir, 'bin');
    mkdirSync(binDir);
    const wrapper = join(binDir, 'traced-sh');
    writeFileSync(wrapper, buildScriptShellWrapper({ seccompBpf }));
    chmodSync(wrapper, 0o755);
    shellFlag = ` --script-shell "${wrapper}"`;
  }
  const npmCommand = `"${nodeBin}" "${npmCli}" ${npmVerb} --dangerously-allow-all-scripts --foreground-scripts${shellFlag} --no-audit --no-fund --no-update-notifier`;
  // traceScope 'all': strace becomes the sandbox's command and npm runs underneath it, so everything
  // npm does is recorded. traceScope 'scripts' (default): only the lifecycle scripts are recorded.
  const command = trace && !scriptsOnly ? buildStraceCommand({ traceFile, command: npmCommand, seccompBpf }) : npmCommand;

  const started = Date.now();
  let exec;
  let error;
  try {
    exec = await run({
      command,
      workingDirectory: installDir,
      filesystem: {
        readwritePaths: [workDir],
        readonlyPaths: [prefix],
      },
      network: { egress: { default: 'deny' } },
      environment: {
        HOME: homeDir,
        npm_config_cache: cacheDir,
        PATH: `${dirname(nodeBin)}:/usr/local/bin:/usr/bin:/bin`,
        TASTER_TRACE_DIR: traceDir,
      },
      inheritDefaultEnvironment: true,
      timeoutMs,
    });
  } catch (e) {
    error = `sandbox failure: ${e instanceof Error ? e.message : String(e)}`;
  }
  const durationMs = Date.now() - started;

  // Read back what the install produced. A failed install may have produced nothing, which is fine.
  let manifest = {};
  let pkg = { name: 'unknown', version: '0.0.0', sha256 };
  try {
    const deps = Object.keys(readJson(join(installDir, 'package.json')).dependencies ?? {});
    if (source.kind === 'project') {
      // The "package" is the project itself; its dependencies are in installedPackages.
      manifest = readJson(join(installDir, 'package.json'));
      pkg = { name: manifest.name ?? 'unnamed-project', version: manifest.version ?? '0.0.0', sha256 };
    } else if (deps.length > 0) {
      manifest = readJson(join(installDir, 'node_modules', deps[0], 'package.json'));
      pkg = { name: manifest.name, version: manifest.version, sha256 };
    }
  } catch { /* nothing installed */ }

  const scripts = manifest.scripts ?? {};
  if (!error && exec?.exitCode !== 0) error = `npm exited with code ${exec?.exitCode}`;
  let traceWritten = false;
  let scriptsRun = [];
  if (scriptsOnly) {
    // No scripts ran means an empty trace, which is a valid answer, not a failure.
    scriptsRun = mergeTraceFiles(traceDir, traceFile).scripts;
    traceWritten = true;
  } else if (trace) {
    traceWritten = existsSync(traceFile);
    if (!traceWritten && !error) error = 'tracing was requested but strace produced no trace file';
  }

  return {
    package: pkg,
    installDir,
    manifest,
    lifecycle: {
      preinstall: scripts.preinstall ?? null,
      install: scripts.install ?? null,
      postinstall: scripts.postinstall ?? null,
    },
    scriptsRun,
    installedPackages: listInstalledPackages(installDir),
    run: { exitCode: exec?.exitCode ?? -1, durationMs, timedOut: exec?.timedOut ?? false },
    output: { stdout: truncate(exec?.stdout ?? ''), stderr: truncate(exec?.stderr ?? '') },
    warnings: [...notes, ...(exec?.warnings ?? [])],
    network: [],
    trace: traceWritten ? traceFile : null,
    ...(error ? { error } : {}),
  };
}
