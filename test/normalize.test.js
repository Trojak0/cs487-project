// Run with: npm test
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { categorize, normalizeTrace, parseSockaddr } from '../src/trace/normalize.js';
import { decodeString, fdPath, parseArgv, parseTrace, splitArgs } from '../src/trace/parse.js';
import { buildStraceCommand } from '../src/trace/strace.js';

test('splitArgs respects strings, nesting and fd annotations', () => {
  assert.deepEqual(
    splitArgs('AT_FDCWD</a, b>, "x, y\\"z", {a=1, b=[2, 3]}, 0'),
    ['AT_FDCWD</a, b>', '"x, y\\"z"', '{a=1, b=[2, 3]}', '0'],
  );
});

test('decodeString handles escapes and truncation markers', () => {
  assert.equal(decodeString('"a\\nb\\"c\\x41\\101"'), 'a\nb"cAA');
  assert.equal(decodeString('"long..."...'), 'long...');
  assert.equal(decodeString('3'), null);
});

test('parseArgv and fdPath', () => {
  assert.deepEqual(parseArgv('["sh", "-c", "ls /"]'), ['sh', '-c', 'ls /']);
  assert.equal(parseArgv('["sh", "-c", "ls"...]'), null); // truncated
  assert.equal(fdPath('AT_FDCWD</tmp/x>'), '/tmp/x');
  assert.equal(fdPath('AT_FDCWD'), null);
});

test('regression: socket fd annotations contain a ">" (from "->") and must not break parsing', () => {
  const line = '7  00:00:00.1 accept4(3<TCP:[0.0.0.0:80]>, NULL, NULL, SOCK_CLOEXEC) = 8<TCP:[10.0.0.1:80->10.0.0.2:5555]>\n';
  const { events, stats } = parseTrace(line);
  assert.equal(stats.unparsedLines, 0);
  assert.equal(events[0].ret.num, 8);
  assert.equal(events[0].ret.fdAnnotation, 'TCP:[10.0.0.1:80->10.0.0.2:5555]');
  assert.equal(events[0].args.length, 4);
});

test('parseSockaddr: inet, inet6, unix', () => {
  assert.deepEqual(parseSockaddr('{sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("9.9.9.9")}'),
    { family: 'AF_INET', address: '9.9.9.9', port: 443, path: null });
  assert.deepEqual(parseSockaddr('{sa_family=AF_INET6, sin6_port=htons(53), sin6_flowinfo=htonl(0), inet_pton(AF_INET6, "::1", &sin6_addr), sin6_scope_id=0}'),
    { family: 'AF_INET6', address: '::1', port: 53, path: null });
  assert.equal(parseSockaddr('{sa_family=AF_UNIX, sun_path="/run/x.sock"}').path, '/run/x.sock');
});

test('categorize', () => {
  const ctx = { workDir: '/tmp/w', installDir: '/tmp/w/install', nodePrefix: '/home/u/.nvm/v24' };
  assert.equal(categorize('/tmp/w/install/node_modules/a/index.js', ctx), 'package');
  assert.equal(categorize('/tmp/w/cache/x', ctx), 'scratch');
  assert.equal(categorize('/home/u/.nvm/v24/bin/node', ctx), 'runtime');
  assert.equal(categorize('/usr/lib/libc.so.6', ctx), 'runtime');
  assert.equal(categorize('/etc/ld.so.cache', ctx), 'system-config');
  assert.equal(categorize('/etc/passwd', ctx), 'other');
  assert.equal(categorize('/home/u/.ssh/id_rsa', ctx), 'other');
});

const SAMPLE = `
10    00:00:00.000100 execve("/usr/bin/sh", ["sh", "-c", "npm install"], 0x1 /* 3 vars */) = 0
10    00:00:00.000200 clone(child_stack=NULL, flags=CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD|CLONE_SYSVSEM|CLONE_SETTLS, parent_tid=[11], tls=0x7f) = 11
11    00:00:00.000300 openat(AT_FDCWD</work>, "x.txt", O_WRONLY|O_CREAT|O_TRUNC, 0666) = 3</work/x.txt>
10    00:00:00.000400 clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD, child_tidptr=0x7f) = 12
12    00:00:00.000500 execve("/usr/bin/sh", ["sh", "-c", "node postinstall.js"], 0x1 /* 3 vars */) = 0
12    00:00:00.000600 clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD, child_tidptr=0x7f) = 13
13    00:00:00.000700 execve("/usr/bin/node", ["node", "postinstall.js"], 0x1 /* 3 vars */) = 0
13    00:00:00.000750 openat(AT_FDCWD</work>, "/home/u/.ssh/id_rsa", O_RDONLY) = -1 ENOENT (No such file or directory)
13    00:00:00.000760 openat(AT_FDCWD</work>, "/home/u/.ssh/id_rsa", O_RDONLY) = -1 ENOENT (No such file or directory)
13    00:00:00.000800 connect(5<TCP:[1.2.3.4:5->9.9.9.9:443]>, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("9.9.9.9")}, 16) = -1 EINPROGRESS (Operation now in progress)
12    00:00:00.000900 wait4(-1,  <unfinished ...>
13    00:00:00.001000 +++ exited with 0 +++
12    00:00:00.001100 <... wait4 resumed>[{WIFEXITED(s) && WEXITSTATUS(s) == 0}], 0, NULL) = 13
12    00:00:00.001200 --- SIGCHLD {si_signo=SIGCHLD, si_code=CLD_EXITED, si_pid=13, si_uid=0, si_status=0, si_utime=0, si_stime=0} ---
12    00:00:00.001300 +++ exited with 0 +++
10    00:00:00.001400 +++ exited with 0 +++
`;

const CTX = { lifecycle: { postinstall: 'node postinstall.js' }, workDir: '/work' };

test('process tree, origin attribution and thread folding', () => {
  const ev = normalizeTrace(SAMPLE, CTX);
  assert.equal(ev.stats.unparsedLines, 0);
  assert.equal(ev.stats.threadsFolded, 1);
  assert.deepEqual(ev.processes.map((p) => p.pid), [10, 12, 13]);
  const [npm, script, node] = ev.processes;
  assert.equal(npm.origin, 'npm');
  assert.equal(script.ppid, 10);
  assert.equal(script.origin, 'lifecycle:postinstall');
  assert.equal(node.ppid, 12);
  assert.equal(node.origin, 'lifecycle:postinstall'); // inherited from its parent
  assert.equal(node.exitCode, 0);
});

test('a worker thread\'s file access belongs to its process', () => {
  const ev = normalizeTrace(SAMPLE, CTX);
  const f = ev.files.find((x) => x.path === '/work/x.txt'); // relative path resolved through the cwd annotation
  assert.equal(f.op, 'write');
  assert.equal(f.origin, 'npm');
  assert.deepEqual(f.pids, [10]); // thread 11 folded into process 10
});

test('repeated events are deduplicated with a count; failures are kept', () => {
  const ev = normalizeTrace(SAMPLE, CTX);
  const probes = ev.files.filter((x) => x.path === '/home/u/.ssh/id_rsa');
  assert.equal(probes.length, 1);
  assert.equal(probes[0].count, 2);
  assert.equal(probes[0].ok, false);
  assert.equal(probes[0].errno, 'ENOENT');
  assert.equal(probes[0].origin, 'lifecycle:postinstall');
  assert.equal(probes[0].category, 'other');
  assert.deepEqual(probes[0].tags, ['credentials']);
});

test('tags: credential reads and persistence writes are flagged wherever the path lives', () => {
  const trace = `
1  00:00:00.1 execve("/usr/bin/sh", ["sh", "-c", "node x.js"], 0x1 /* 1 vars */) = 0
1  00:00:00.2 openat(AT_FDCWD</w>, "/w/home/.aws/credentials", O_RDONLY) = -1 ENOENT (No such file or directory)
1  00:00:00.3 openat(AT_FDCWD</w>, "/w/home/.bashrc", O_WRONLY|O_APPEND|O_CREAT, 0666) = 3</w/home/.bashrc>
1  00:00:00.4 openat(AT_FDCWD</w>, "/w/home/.bashrc", O_RDONLY) = 3</w/home/.bashrc>
`;
  const ev = normalizeTrace(trace, { lifecycle: { postinstall: 'node x.js' }, workDir: '/w' });
  const get = (op, p) => ev.files.find((f) => f.op === op && f.path === p);
  assert.equal(get('read', '/w/home/.aws/credentials').category, 'scratch'); // HOME is redirected into scratch
  assert.deepEqual(get('read', '/w/home/.aws/credentials').tags, ['credentials']);
  assert.deepEqual(get('write', '/w/home/.bashrc').tags, ['persistence']);
  assert.equal(get('read', '/w/home/.bashrc').tags, undefined); // reading a startup file is not persistence
});

test('network connect is recorded; EINPROGRESS counts as an attempt in progress', () => {
  const ev = normalizeTrace(SAMPLE, CTX);
  const c = ev.network.find((n) => n.kind === 'connect');
  assert.equal(c.address, '9.9.9.9');
  assert.equal(c.port, 443);
  assert.equal(c.ok, true);
  assert.equal(c.origin, 'lifecycle:postinstall');
});

test('network entries carry the protocol from the socket annotation', () => {
  const trace = `
1  00:00:00.1 connect(5<TCP:[39422]>, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("9.9.9.9")}, 16) = -1 EINPROGRESS (Operation now in progress)
1  00:00:00.2 connect(6<UDP:[41234]>, {sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("127.0.0.53")}, 16) = 0
`;
  const ev = normalizeTrace(trace);
  assert.equal(ev.network.find((n) => n.port === 443).protocol, 'tcp');
  assert.equal(ev.network.find((n) => n.port === 53).protocol, 'udp');
});

test('protocol is learned from socket() because strace labels a fresh fd <socket:[inode]>', () => {
  const trace = `
1  00:00:00.1 socket(AF_INET, SOCK_DGRAM|SOCK_CLOEXEC|SOCK_NONBLOCK, IPPROTO_IP) = 7<socket:[111]>
1  00:00:00.2 connect(7<socket:[111]>, {sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("10.0.0.2")}, 16) = 0
1  00:00:00.3 socket(AF_UNIX, SOCK_STREAM|SOCK_CLOEXEC, 0) = 8<socket:[112]>
1  00:00:00.4 connect(8<socket:[112]>, {sa_family=AF_UNIX, sun_path="/run/x.sock"}, 110) = 0
`;
  const ev = normalizeTrace(trace);
  assert.equal(ev.network.find((n) => n.port === 53).protocol, 'udp');
  assert.equal(ev.network.find((n) => n.family === 'AF_UNIX' && n.kind === 'connect').protocol, undefined);
});

test('unfinished/resumed pairs are rejoined, not counted as parse failures', () => {
  const { events, stats } = parseTrace(SAMPLE);
  assert.equal(stats.unparsedLines, 0);
  assert.ok(events.some((e) => e.kind === 'syscall' && e.name === 'wait4' && e.ret.num === 13));
});

test('PATH-search noise is tagged lookup, a real probe is not', () => {
  const trace = `
1  00:00:00.1 execve("/usr/bin/sh", ["sh", "-c", "id"], 0x1 /* 1 vars */) = 0
1  00:00:00.2 newfstatat(AT_FDCWD</>, "/opt/tools/bin/id", 0x7ff, 0) = -1 ENOENT (No such file or directory)
1  00:00:00.3 newfstatat(AT_FDCWD</>, "/home/u/.ssh/id_rsa", 0x7ff, 0) = -1 ENOENT (No such file or directory)
1  00:00:00.4 execve("/usr/bin/id", ["id"], 0x1 /* 1 vars */) = 0
`;
  const ev = normalizeTrace(trace);
  assert.equal(ev.files.find((f) => f.path === '/opt/tools/bin/id').category, 'lookup');
  assert.equal(ev.files.find((f) => f.path === '/home/u/.ssh/id_rsa').category, 'other');
});

test('buildStraceCommand has the agreed shape', () => {
  const cmd = buildStraceCommand({ traceFile: '/t/x.log', command: 'echo hi' });
  assert.match(cmd, /^strace -f -tt -y -s 256 -e trace=%process,%file,%network -o "\/t\/x\.log" -- echo hi$/);
});

test('buildStraceCommand: seccompBpf adds the flag in front of -f', () => {
  const cmd = buildStraceCommand({ traceFile: '/t/x.log', command: 'echo hi', seccompBpf: true });
  assert.match(cmd, /^strace --seccomp-bpf -f -tt /);
});

// Live test against a real strace, skipped where strace or ptrace is unavailable.
const hasStrace = spawnSync('strace', ['-V']).status === 0;
test('live: real strace output round-trips through the normalizer', { skip: !hasStrace && 'strace not installed' }, (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'taster-live-'));
  const out = join(dir, 'out.txt');
  const traceFile = join(dir, 'strace.log');
  writeFileSync(join(dir, 'run.sh'), `sh -c 'echo hello > "${out}"'\n`);
  const cmd = buildStraceCommand({ traceFile, command: `sh -c 'sh -c "echo hello > ${out}"'` });
  const r = spawnSync('sh', ['-c', cmd]);
  if (r.status !== 0) return t.skip('ptrace not permitted here');
  const ev = normalizeTrace(readFileSync(traceFile, 'utf8'), {
    lifecycle: { postinstall: `echo hello > ${out}` },
    workDir: dir,
  });
  assert.equal(ev.stats.unparsedLines, 0);
  const w = ev.files.find((f) => f.path === out && f.op === 'write');
  assert.ok(w, 'the write to the output file is recorded');
  assert.equal(w.origin, 'lifecycle:postinstall');
  assert.equal(execFileSync('cat', [out], { encoding: 'utf8' }), 'hello\n');
});
