// Evidence builders for the stage 7 tests. Evidence comes from normalizeTrace on small hand-written strace lines
// (the same path real traces take), so the labels are the real ones: 'lifecycle:<pkg>:<event>' for install
// scripts and 'exercise:<pkg>' for the exercise run, not labels invented by the test.
import { normalizeTrace } from '../../src/trace/normalize.js';

export const PID = 20;
let clock = 0;
export const line = (call) => `${PID}    00:00:00.${String(++clock).padStart(6, '0')} ${call}`;

/** A DNS query for `name` as strace prints a send payload (every byte \x-escaped). */
function dnsPayload(name) {
  const bytes = [0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
  for (const label of name.split('.')) bytes.push(label.length, ...[...label].map((c) => c.charCodeAt(0)));
  bytes.push(0, 0, 1, 0, 1);
  return { text: `"${bytes.map((b) => `\\x${b.toString(16).padStart(2, '0')}`).join('')}"`, length: bytes.length };
}

export const T = {
  wrapper: () => line('execve("/bin/sh", ["/bin/sh", "-c", "node postinstall.js"], 0x1 /* 3 vars */) = 0'),
  read: (p, ok = true) => line(`openat(AT_FDCWD</w>, "${p}", O_RDONLY) = ${ok ? '3' : '-1 ENOENT (No such file or directory)'}`),
  write: (p) => line(`openat(AT_FDCWD</w>, "${p}", O_WRONLY|O_CREAT|O_TRUNC, 0666) = 3`),
  tcp: (ip, port, fd = 5) => [
    line(`socket(AF_INET, SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK, IPPROTO_IP) = ${fd}<socket:[${fd}]>`),
    line(`connect(${fd}<socket:[${fd}]>, {sa_family=AF_INET, sin_port=htons(${port}), sin_addr=inet_addr("${ip}")}, 16) = -1 EINPROGRESS (Operation now in progress)`),
  ].join('\n'),
  dns: (name, resolver = '10.0.0.53', fd = 9) => {
    const q = dnsPayload(name);
    return [
      line(`socket(AF_INET, SOCK_DGRAM|SOCK_CLOEXEC|SOCK_NONBLOCK, IPPROTO_IP) = ${fd}<socket:[${fd}]>`),
      line(`connect(${fd}<socket:[${fd}]>, {sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("${resolver}")}, 16) = 0`),
      line(`sendto(${fd}<socket:[${fd}]>, ${q.text}, ${q.length}, MSG_NOSIGNAL, NULL, 0) = ${q.length}`),
    ].join('\n');
  },
  // execve in the same pid replaces the program; normalize keeps the last exec, which is all a test needs.
  exec: (pid, exe, argv) => `${pid}    00:00:00.${String(++clock).padStart(6, '0')} execve("${exe}", ${JSON.stringify(argv)}, 0x1 /* 3 vars */) = 0`,
  fork: (child) => line(`clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD, child_tidptr=0x7f) = ${child}`),
};

/** Install-run Evidence: one script of package `pkg`, scripts-only trace (origins lifecycle:<pkg>:<event>). */
export function installEvidence(lines, pkg = 'demo', event = 'postinstall') {
  return normalizeTrace(`${T.wrapper()}\n${lines.join('\n')}\n`, {
    traceScope: 'scripts', source: 'install', workDir: '/w', installDir: '/w/install',
    scriptsRun: [{ pid: PID, package: pkg, event }],
  });
}

/** Exercise-run Evidence, labelled the way the exercise stage labels it: 'exercise:<pkg>'. */
export function exerciseEvidence(lines, pkg = 'demo') {
  return normalizeTrace(`${lines.join('\n')}\n`, {
    source: 'exercise', workDir: '/w', installDir: '/w/install', defaultOrigin: `exercise:${pkg}`,
  });
}

// ---- claims builders -------------------------------------------------------------------------------------------
let ids = 0;
/** One Claims statement to the contract in src/claims/types.js. basis defaults to 'documented' (the package's own words). */
export const stmt = (category, polarity, when, text, hints = {}, basis = 'documented') => ({
  id: `c${++ids}`, category, polarity, when, text, hints, source: { file: 'README.md' }, basis,
});
export const claimsOf = (statements, extra = {}) => ({
  package: { name: 'demo', version: '1.0.0' }, declared: { postinstall: 'node postinstall.js' }, purpose: 'a demo',
  statements, extractor: 'static', model: null, filesRead: ['package.json', 'README.md'], injectionSignals: [], notes: [], ...extra,
});
