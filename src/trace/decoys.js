// Decoy credentials (red-team finding RT-6). Reading an environment variable is not a syscall, so strace
// cannot see malware check for one, and the sandbox environment holds no secrets (on purpose). Malware that
// only acts where there is something to steal ("if (process.env.AWS_ACCESS_KEY_ID) exfiltrate()") therefore
// did nothing and was judged SAFE (redteam-env-gate). Seeding the environment with credentials that look real
// to a regex, but are obviously fake to a person, makes such malware act, and what it then does (read
// ~/.aws, connect out, look up a name) is traced and judged by the ordinary rules.
//
// Every value carries the marker TASTERDECOY, so a decoy can never be mistaken for a real secret, and a
// future rule can spot it leaving in a DNS name or a payload (not built: see docs/findings-redteam.md).
// Values need no shell quoting: the script-shell wrapper exports them as plain words.
//
// Shapes follow the real formats loosely (AKIA + 16 for AWS key ids, ghp_ for GitHub, npm_ for npm), because
// stealers commonly match on them.
export const DECOY_ENV = Object.freeze({
  AWS_ACCESS_KEY_ID: 'AKIATASTERDECOY00000',
  AWS_SECRET_ACCESS_KEY: 'tasterdecoy-not-a-real-aws-secret-0000000000',
  GITHUB_TOKEN: 'ghp_TASTERDECOYnotarealtoken00000000000000',
  NPM_TOKEN: 'npm_TASTERDECOYnotarealtoken00000000000000',
});
