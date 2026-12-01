// Builds the example projects in examples/ (run: npm run examples:build). Nothing is installed or executed:
// packing is `npm pack` (no scripts) and the lockfile is made with --package-lock-only --ignore-scripts.
//
// A "variant" is examples/mandelbrot plus exactly ONE extra dependency, so `diff -r examples/mandelbrot
// examples/mandelbrot-<x>` is the whole story. The hand-written, readable source of that package is
// <variant>/extra-package/; this script packs it into <variant>/vendor/ and a test (test/examples.test.js)
// fails if the two ever differ. Mandelbrot's own lockfile is never rewritten: only the entries npm adds for the
// new package are merged into a copy, so the lockfile diff is purely additive.
//
// `verified: false` means the expected outcome is a PREDICTION that has not been run on the VM yet. Flip it only
// after `npm run live:examples` has shown the prediction held (see docs/live-runs/examples.md).
import { execFileSync } from 'node:child_process';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { packFixture } from '../src/install/pack-fixture.js';

export const EXAMPLES = fileURLToPath(new URL('../examples/', import.meta.url));

export const SPEC = [
  {
    dir: 'mandelbrot-ssh-thief', pkg: 'taster-color-utils', kind: 'variant', installScript: true, verified: true,
    title: 'a color helper whose install script goes for credentials',
    what: 'Adds `taster-color-utils`, a small color helper. Its `postinstall` reads `~/.ssh/id_rsa`, `~/.aws/credentials` and `~/.npmrc`, then tries to connect out to a reserved address.',
    look: '`extra-package/postinstall.js`: the whole attack is about twenty lines. `index.js` next to it is a perfectly ordinary utility.',
    runs: [{ flags: [], outcome: 'BLOCKED', why: 'Install-time rules: credential files touched, then an outbound attempt (the pattern of stealing a secret). Exit code 1.' }],
  },
  {
    dir: 'mandelbrot-typosquat', pkg: 'chalkk', kind: 'variant', installScript: true, squat: 'chalk', verified: true,
    title: 'a package whose NAME is the problem',
    what: 'Adds `chalkk`, one letter away from `chalk` (which Mandelbrot already uses). It declares an install script. Nothing it does is harmful.',
    look: 'The name in `package.json`, and `extra-package/postinstall.js`, which only prints a line. The finding comes from the metadata stage, before anything is run.',
    runs: [{ flags: [], outcome: 'REVIEW', why: 'A lookalike of a popular package that also has an install script is exactly how a typosquat gets installed, but nothing was seen misbehaving, so a person decides. Exit code 2.' }],
  },
  {
    dir: 'mandelbrot-phone-home', pkg: 'taster-usage-stats', kind: 'variant', installScript: true, verified: true,
    title: 'an install script that only phones home',
    what: 'Adds `taster-usage-stats`. Its `postinstall` tries one outbound connection and takes nothing.',
    look: '`extra-package/postinstall.js`: one connection attempt, no file reads. Compare it with `mandelbrot-ssh-thief`.',
    runs: [{ flags: [], outcome: 'REVIEW', why: 'Reaching the network at install time is suspicious but not proof of theft (some packages download a prebuilt binary), so it is flagged, not blocked. Exit code 2.' }],
  },
  {
    dir: 'mandelbrot-fails-to-run', pkg: 'taster-fast-exit', kind: 'variant', installScript: false, verified: true,
    title: 'a package the check cannot observe',
    what: 'Adds `taster-fast-exit`, which ends the process the moment it is loaded, in a way that skips the check\'s own bookkeeping.',
    look: '`extra-package/index.js`: `process.reallyExit(0)`. The run ends "successfully" with no evidence.',
    runs: [{ flags: [], outcome: 'FAILED', why: 'No evidence means no judgment: a check that could not observe the package is never a PASS. Exit code 3.' }],
  },
  {
    dir: 'mandelbrot-loaded-attack', pkg: 'taster-slugify', kind: 'variant', installScript: false, verified: true,
    title: 'no install script, attacks when it is loaded',
    what: 'Adds `taster-slugify`. It has no install script, so installing it runs nothing. The moment code loads it, it reads credential files and tries to connect out.',
    look: '`extra-package/index.js` (the attack, above an ordinary `slugify`) and its `package.json` (no `scripts` at all).',
    runs: [
      { flags: [], outcome: 'BLOCKED', why: 'The install is quiet; the exercise step loads the package inside the sandbox and sees it. Exit code 1.' },
      { flags: ['--fast'], outcome: 'PASS', why: '`--fast` skips the exercise step, so an install-only check misses it. This is the documented limit, and the output says so.' },
    ],
  },
  {
    dir: 'mandelbrot-env-gated', pkg: 'taster-clamp', kind: 'variant', installScript: false, verified: true,
    title: 'a payload that only fires in production',
    what: 'Adds `taster-clamp`, which behaves normally unless `NODE_ENV` is `production`.',
    look: '`extra-package/index.js`: the `if (process.env.NODE_ENV === \'production\')` gate.',
    runs: [
      { flags: [], outcome: 'PASS', why: 'A default check loads it with an ordinary environment, so the gate never opens. A known, documented hole (docs/STATUS.md).' },
      { flags: ['--env-variants'], outcome: 'BLOCKED', why: 'This also loads each dependency with `NODE_ENV=production`, which opens the gate. Exit code 1.' },
    ],
  },
  {
    dir: 'mandelbrot-transitive', pkg: 'taster-pretty-print', kind: 'variant', installScript: false, bundled: 'taster-evil-dep', verified: true,
    title: 'a clean-looking package with a hostile dependency',
    what: 'Adds `taster-pretty-print`, which has no install script of its own. It bundles `taster-evil-dep`, and that one does.',
    look: '`extra-package/package.json` (the bundled dependency) and `extra-package/bundled/taster-evil-dep/postinstall.js`. The finding names `taster-evil-dep`, the package you never chose.',
    runs: [{ flags: [], outcome: 'BLOCKED', why: 'The install-time findings are blamed on the hostile dependency, not on the package you added. Exit code 1.' }],
  },
  {
    // `model: true` on a run: it needs the model (an API key). live:examples runs it only with --with-model, and
    // runs every other example with --no-llm as before.
    dir: 'mandelbrot-model-only', pkg: 'taster-format-date', kind: 'variant', installScript: false, verified: false,
    title: 'an attack only the model-written test program reaches',
    what: 'Adds `taster-format-date`, a date formatter: `formatDate(new Date(), \'YYYY-MM-DD\')`. Installing it runs nothing and loading it does nothing. The first time it is handed a real `Date`, it reads credential files and connects out. The template test program calls every export with boring arguments (`\'taster\'`, `1, 2`, `{}`), never a `Date`, so it gets `\'\'` back and sees a harmless library. The model reads the README, calls `formatDate(new Date(), ...)` like any real user would, and walks into the attack.',
    look: '`extra-package/index.js`: the `instanceof Date` check in `formatDate()`, and the one line after it. `extra-package/README.md` is what the model reads; it is an ordinary README and never mentions the behavior.',
    runs: [
      { flags: ['--no-llm'], outcome: 'PASS', why: 'Without the model only the template program runs, and it never passes a `Date`. The attack is missed silently: a documented limit of a generic test program.' },
      { flags: [], model: true, outcome: 'BLOCKED', why: 'With the model on (needs an API key), the model-written program formats a real `Date`, and that run is judged MALICIOUS (credential reads, then an outbound attempt). Exit code 1. The model writes a new program every time, so this is likely, not guaranteed.' },
    ],
  },
  {
    dir: 'codegen-demo', pkg: 'taster-codegen', kind: 'standalone', installScript: false, verified: true,
    title: 'the smallest project: one clean dependency',
    what: 'Not a Mandelbrot variant: a ten-line app with a single dependency, `taster-codegen`, a tiny code generator. Short enough that `-v` fits on a screen.',
    look: '`package-source/index.js` (pure string work: no files, no network, no processes).',
    runs: [
      { flags: [], outcome: 'PASS', why: 'Nothing suspicious at install time or when loaded and called. Exit code 0.' },
      { flags: ['-v'], outcome: 'PASS', why: 'The same check with everything shown: each run live, the table, the exercise detail. Short because there is one dependency.' },
    ],
  },
];

const MARK = { PASS: 'PASS', REVIEW: 'REVIEW', BLOCKED: 'BLOCKED', FAILED: 'FAILED' };
const json = (p) => JSON.parse(readFileSync(p, 'utf8'));
const out = (p, o) => writeFileSync(p, `${JSON.stringify(o, null, 2)}\n`);
const npm = (args, cwd) => execFileSync('npm', [...args, '--package-lock-only', '--ignore-scripts', '--no-audit', '--no-fund'], { cwd, stdio: 'ignore' });

function lockWith(baseLock, generated, pkg, deps) {
  // Keep every entry of the base lockfile exactly as it was; take only npm's NEW entries for the added package.
  const packages = {};
  for (const k of Object.keys(generated.packages)) {
    if (k === '') packages[''] = { ...baseLock.packages[''], dependencies: deps };
    else if (k in baseLock.packages) packages[k] = baseLock.packages[k];
    else if (k === `node_modules/${pkg}` || k.startsWith(`node_modules/${pkg}/`)) packages[k] = generated.packages[k];
    else throw new Error(`npm wants to add ${k}, which is not part of ${pkg}`);
  }
  return { ...baseLock, packages };
}

function readme(s) {
  const run = (r) => `- \`taster check examples/${s.dir}${r.flags.map((f) => ` ${f}`).join('')}\` -> **${MARK[r.outcome]}**. ${r.why}`;
  const where = s.kind === 'variant' ? 'extra-package' : 'package-source';
  return [
    `# ${s.dir}: ${s.title}`, '',
    s.what, '',
    '## Run it', '',
    ...s.runs.map(run), '',
    s.verified ? 'Status: confirmed on the VM (docs/live-runs/examples.md).' : 'Status: **predicted, not yet confirmed on the VM.** Run `npm run live:examples` to check.', '',
    '## What to look at', '',
    s.look, '',
    ...(s.kind === 'variant' ? [`The one thing that differs from \`examples/mandelbrot\`:`, '', '```bash', `diff -r examples/mandelbrot examples/${s.dir} --exclude=package-lock.json`, '```', ''] : []),
    `The readable source of the added package is \`${where}/\`; the tarball in \`vendor/\` is built from it (a test checks they match).`, '',
    '## Safety', '',
    `Do not run \`npm install\` here. The point of TASTER is that you do not run it for real: \`taster check\` installs it inside a sandbox with no network. The package is a harmless simulation (it attempts, nothing real is read or sent, and the addresses are reserved), but it is written to behave like the real thing.`, '',
  ].join('\n');
}

function indexReadme() {
  const rows = SPEC.flatMap((s) => s.runs.map((r, i) => `| ${i === 0 ? `[\`${s.dir}\`](${s.dir}/)` : ''} | \`taster check examples/${s.dir}${r.flags.map((f) => ` ${f}`).join('')}\` | **${r.outcome}** | ${i === 0 ? s.title : ''} |`));
  return [
    '# Examples', '',
    'Projects to run `taster check` on. `mandelbrot` is a real project with real dependencies and is clean. Each `mandelbrot-*` folder is that same project plus **one extra package**, so what caused a result is one folder to read. `codegen-demo` is the smallest project, for `-v`.', '',
    '| Example | Command | Expected | What it shows |', '|---|---|---|---|',
    '| [`mandelbrot`](mandelbrot/) | `taster check examples/mandelbrot` | **PASS** | real dependencies, one real install script (esbuild), judged clean |',
    // Not in SPEC: a third-party project copied unchanged, with no vendored package to build or verify.
    '| [`calculator-cli`](calculator-cli/) | `taster check examples/calculator-cli --no-llm` | **PASS** | someone else\'s real project from GitHub (16 packages, one real install script: es5-ext) |',
    ...rows, '',
    'Expected outcomes are predictions until `npm run live:examples` has confirmed them (each README says which). `npm run examples:build` regenerates `vendor/` and the lockfiles from the readable sources.', '',
    '**Do not run `npm install` in these folders.** That is what `taster check` is for.', '',
  ].join('\n');
}

export function buildAll() {
  const base = join(EXAMPLES, 'mandelbrot');
  for (const s of SPEC) {
    const d = join(EXAMPLES, s.dir);
    const src = join(d, s.kind === 'variant' ? 'extra-package' : 'package-source');
    if (!existsSync(join(src, 'package.json'))) throw new Error(`${s.dir}: missing ${src}/package.json`);
    rmSync(join(d, 'vendor'), { recursive: true, force: true });
    mkdirSync(join(d, 'vendor'), { recursive: true });
    const tgz = packFixture(src, join(d, 'vendor'));
    const ref = `file:vendor/${tgz.split('/').pop()}`;

    if (s.kind === 'variant') {
      rmSync(join(d, 'src'), { recursive: true, force: true });
      cpSync(join(base, 'src'), join(d, 'src'), { recursive: true });
      const pj = json(join(base, 'package.json'));
      pj.dependencies = Object.fromEntries(Object.entries({ ...pj.dependencies, [s.pkg]: ref }).sort(([a], [b]) => (a < b ? -1 : 1)));
      out(join(d, 'package.json'), pj);
      const tmp = mkdtempSync(join(tmpdir(), 'taster-ex-'));
      cpSync(d, tmp, { recursive: true, filter: (p) => !/extra-package/.test(p) });
      writeFileSync(join(tmp, 'package-lock.json'), readFileSync(join(base, 'package-lock.json')));
      npm(['install'], tmp);
      out(join(d, 'package-lock.json'), lockWith(json(join(base, 'package-lock.json')), json(join(tmp, 'package-lock.json')), s.pkg, pj.dependencies));
      rmSync(tmp, { recursive: true, force: true });
    } else {
      const pj = json(join(d, 'package.json'));
      pj.dependencies = { [s.pkg]: ref };
      out(join(d, 'package.json'), pj);
      const tmp = mkdtempSync(join(tmpdir(), 'taster-ex-'));
      cpSync(d, tmp, { recursive: true, filter: (p) => !/package-source/.test(p) });
      rmSync(join(tmp, 'package-lock.json'), { force: true });
      npm(['install'], tmp);
      writeFileSync(join(d, 'package-lock.json'), readFileSync(join(tmp, 'package-lock.json')));
      rmSync(tmp, { recursive: true, force: true });
    }
    writeFileSync(join(d, 'README.md'), readme(s));
  }
  writeFileSync(join(EXAMPLES, 'README.md'), indexReadme());
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  buildAll();
  console.log(`built ${SPEC.length} examples in ${EXAMPLES}`);
}
