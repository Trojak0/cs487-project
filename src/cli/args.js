// `taster check` argument parsing. Pure, and strict on purpose: an argument that is not a known flag and starts
// with '-' is an error, never a directory and never ignored. The silent readings are the dangerous ones: a
// typo of --no-llm that leaves the model ON (it sends package text to an API), or of --fast that runs the
// full check when the user wanted the quick one.

const FLAGS = new Map([
  ['--json', 'json'], ['--no-llm', 'noLlm'], ['--fast', 'fast'], ['--deep', 'deep'], ['--env-variants', 'envVariants'],
  ['-v', 'verbose'], ['--verbose', 'verbose'],
]);

/**
 * @param {string[]} argv   process.argv.slice(2)
 * @returns {{ help: boolean, dir: string, flags: { json: boolean, noLlm: boolean, fast: boolean, deep: boolean, envVariants: boolean, verbose: boolean },
 *             errors: string[], warnings: string[] }}
 *   errors: the run must not start (the caller prints them with the usage and exits FAILED). They quote the
 *   offending argument raw: the caller escapes them before printing.
 */
export function parseArgs(argv) {
  const flags = { json: false, noLlm: false, fast: false, deep: false, envVariants: false, verbose: false };
  const out = { help: false, dir: '.', flags, errors: [], warnings: [] };
  const [cmd, ...rest] = argv;
  if (cmd === undefined || cmd === '--help' || cmd === '-h') { out.help = true; return out; }
  if (cmd !== 'check') { out.errors.push(`unknown command: ${cmd}`); return out; }

  const dirs = [];
  for (const a of rest) {
    if (a === '--help' || a === '-h') out.help = true;
    else if (FLAGS.has(a)) flags[FLAGS.get(a)] = true;
    else if (a.startsWith('-')) out.errors.push(`unknown option: ${a}`);
    else dirs.push(a);
  }
  if (dirs.length > 1) out.errors.push(`one project directory at a time (got ${dirs.length})`);
  if (dirs.length) out.dir = dirs[0];

  if (flags.fast && flags.envVariants) out.warnings.push('--env-variants has no effect with --fast (no dependency is loaded)');
  if (flags.noLlm && flags.deep) out.warnings.push('--deep has no effect with --no-llm (no model reads any package)');
  return out;
}
