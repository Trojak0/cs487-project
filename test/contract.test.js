// Holds the code to the written contracts in src/trace/types.js and src/verdict/types.js.
// If this fails after you changed a field, update the typedef AND tell whoever reads Evidence.
// Run with: npm test
import assert from 'node:assert/strict';
import test from 'node:test';
import { normalizeTrace } from '../src/trace/normalize.js';
import { EVIDENCE_SHAPE } from '../src/trace/types.js';
import { judge } from '../src/verdict/verdict.js';
import { VERDICT_SHAPE } from '../src/verdict/types.js';

// One trace that exercises every optional field: a blocked credential read (errno, tags), a rename (to),
// sockets of both kinds, a unix socket (path), a listener, and a DNS query.
const DNS_PAYLOAD = '"\\27\\257\\1 \\0\\1\\0\\0\\0\\0\\0\\0\\5exfil\\7invalid\\0\\0\\1\\0\\1"';
const TRACE = `
20    00:00:00.000100 execve("/bin/sh", ["/bin/sh", "-c", "node x.js"], 0x1 /* 3 vars */) = 0
20    00:00:00.000200 openat(AT_FDCWD</w>, "/h/.ssh/id_rsa", O_RDONLY) = -1 ENOENT (No such file or directory)
20    00:00:00.000250 openat(AT_FDCWD</w>, "/w/a", O_WRONLY|O_CREAT, 0666) = 3</w/a>
20    00:00:00.000300 rename("/w/a", "/w/b") = 0
20    00:00:00.000350 socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP) = 5<socket:[9]>
20    00:00:00.000400 connect(5<socket:[9]>, {sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("9.9.9.9")}, 16) = 0
20    00:00:00.000450 sendto(5<socket:[9]>, ${DNS_PAYLOAD}, 30, 0, NULL, 0) = 30
20    00:00:00.000500 connect(6<socket:[10]>, {sa_family=AF_UNIX, sun_path="/run/x"}, 110) = 0
20    00:00:00.000550 listen(7<socket:[11]>, 128) = 0
20    00:00:00.000600 +++ exited with 0 +++
`;
const ev = normalizeTrace(TRACE, { traceScope: 'scripts', workDir: '/w', scriptsRun: [{ pid: 20, package: 'p', event: 'postinstall' }] });

const within = (entry, shape, label) => {
  for (const k of shape.required) assert.ok(k in entry, `${label}: missing required field '${k}'`);
  for (const k of Object.keys(entry)) assert.ok([...shape.required, ...shape.optional].includes(k), `${label}: undocumented field '${k}'`);
};

test('Evidence has exactly the documented top-level fields', () => {
  assert.deepEqual(Object.keys(ev).sort(), [...EVIDENCE_SHAPE.top].sort());
  assert.deepEqual(Object.keys(ev.stats).sort(), [...EVIDENCE_SHAPE.stats].sort());
});

test('every Evidence entry has its required fields and no undocumented ones', () => {
  assert.ok(ev.processes.length && ev.files.length && ev.network.length && ev.dns.length, 'the sample exercises every list');
  for (const p of ev.processes) within(p, EVIDENCE_SHAPE.process, 'process');
  for (const f of ev.files) within(f, EVIDENCE_SHAPE.file, `file ${f.path}`);
  for (const n of ev.network) within(n, EVIDENCE_SHAPE.network, `network ${n.kind}`);
  for (const d of ev.dns) within(d, EVIDENCE_SHAPE.dns, `dns ${d.name}`);
});

test('the sample really exercises the optional fields (so the check above means something)', () => {
  assert.ok(ev.files.some((f) => f.errno && f.tags), 'errno and tags');
  assert.ok(ev.files.some((f) => f.to), 'to');
  assert.ok(ev.network.some((n) => n.protocol), 'protocol');
  assert.ok(ev.network.some((n) => n.type), 'type');
  assert.ok(ev.network.some((n) => n.path), 'path');
});

test('Evidence survives a JSON round trip unchanged (no Sets, Maps or undefined)', () => {
  assert.deepEqual(JSON.parse(JSON.stringify(ev)), ev);
});

test('a Verdict has exactly the documented shape and also survives JSON', () => {
  const v = judge(ev, { ok: true });
  assert.ok(v.findings.length > 0);
  assert.deepEqual(Object.keys(v).sort(), [...VERDICT_SHAPE.top].sort());
  for (const f of v.findings) assert.deepEqual(Object.keys(f).sort(), [...VERDICT_SHAPE.finding].sort());
  assert.deepEqual(JSON.parse(JSON.stringify(v)), v);
});

test('an UNKNOWN Verdict has the same documented shape and survives JSON', () => {
  const v = judge(ev, { ok: false, reason: 'npm exited with code 127' });
  assert.ok(['UNKNOWN', 'MALICIOUS', 'SUSPICIOUS'].includes(v.verdict));
  const clean = judge({ ...ev, processes: [], files: [], network: [], dns: [] }, { ok: false, reason: 'x' });
  assert.equal(clean.verdict, 'UNKNOWN');
  assert.deepEqual(Object.keys(clean).sort(), [...VERDICT_SHAPE.top].sort());
  assert.deepEqual(JSON.parse(JSON.stringify(clean)), clean);
});
