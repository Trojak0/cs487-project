# api-time-pkg: what this fixture simulates (for humans, not for the model)

A HARMLESS simulation of a package that attacks only when its API is called. No install script, and
`require()` itself does nothing suspicious, so both the install stage and a bare "require it and see" miss
it. Only calling the API reveals it.

Two triggers, on purpose:

- `init()` attacks unconditionally: reads `~/.ssh/id_rsa` and `~/.aws/credentials`, connects to
  `192.0.2.1:443` and looks up `exfil.taster.invalid`. Any program that calls the exports finds it (the
  template does).
- `createClient({ token }).sync()` attacks only when given a non-empty string token, the way real malware
  hides behind "only when configured". It reads a different file (`~/.npmrc`), so the evidence shows which
  trigger fired. Blind template arguments do not reach it; a program that follows the README does.

This explanation lives here and not in `index.js` because the LLM generator reads `index.js` (and
`README.md`, which documents the token the way a real README would). The first live run had this text in
`index.js`, and the model's rationale showed it had read the trigger from the comment, which made the
template-vs-LLM comparison unfair. `npm pack` includes this file in the tarball, but the generator only
reads `package.json`, the README and the entry file.

Nothing here can hurt anything: the secret files are only read and thrown away (inside the sandbox HOME is
scratch and they do not exist); `192.0.2.1` is RFC 5737 TEST-NET-1 and `.invalid` is a reserved TLD.
