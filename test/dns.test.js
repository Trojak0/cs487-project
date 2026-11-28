// DNS query decoding from send payloads. Run with: npm test
import assert from 'node:assert/strict';
import test from 'node:test';
import { decodeDnsQuery, sendPayloads } from '../src/trace/dns.js';
import { decodeString, splitArgs } from '../src/trace/parse.js';
import { normalizeTrace } from '../src/trace/normalize.js';
import { renderReport } from '../src/trace/report.js';

// Payloads copied verbatim from a real trace of the hostile fixture on the Ubuntu ARM VM.
const A_QUERY = '"\\27\\257\\1 \\0\\1\\0\\0\\0\\0\\0\\1\\5exfil\\6taster\\7invalid\\0\\0\\1\\0\\1\\0\\0)\\4\\260\\0\\0\\0\\0\\0\\0"';
const AAAA_QUERY = '"\\30\\256\\1 \\0\\1\\0\\0\\0\\0\\0\\1\\5exfil\\6taster\\7invalid\\0\\0\\34\\0\\1\\0\\0)\\4\\260\\0\\0\\0\\0\\0\\0"';
const SEARCH_DOMAIN = '"_9\\1 \\0\\1\\0\\0\\0\\0\\0\\1\\5exfil\\6taster\\7invalid\\10attlocal\\3net\\0\\0\\1\\0\\1\\0\\0)\\4\\260\\0\\0\\0\\0\\0\\0"';

test('decodeDnsQuery: real A and AAAA queries from the VM', () => {
  assert.deepEqual(decodeDnsQuery(decodeString(A_QUERY)), { name: 'exfil.taster.invalid', qtype: 'A', truncated: false });
  assert.deepEqual(decodeDnsQuery(decodeString(AAAA_QUERY)), { name: 'exfil.taster.invalid', qtype: 'AAAA', truncated: false });
});

test('decodeDnsQuery: the resolver\'s search-domain variant is decoded as its own name', () => {
  assert.equal(decodeDnsQuery(decodeString(SEARCH_DOMAIN)).name, 'exfil.taster.invalid.attlocal.net');
});

test('decodeDnsQuery: not DNS, a response, or malformed returns null', () => {
  assert.equal(decodeDnsQuery('GET / HTTP/1.1\r\n'), null);
  assert.equal(decodeDnsQuery(''), null);
  assert.equal(decodeDnsQuery(null), null);
  const q = decodeString(A_QUERY);
  assert.equal(decodeDnsQuery(q.slice(0, 2) + String.fromCharCode(q.charCodeAt(2) | 0x80) + q.slice(3)), null); // QR=1
  assert.equal(decodeDnsQuery(q.slice(0, 12) + '\xc0\x0c' + q.slice(14)), null); // compression pointer in a question
  assert.equal(decodeDnsQuery(q.slice(0, 12) + '\x7f' + q.slice(13)), null);     // label longer than 63
});

test('decodeDnsQuery: a name cut off by the trace limit is returned and marked truncated', () => {
  const cut = decodeString(A_QUERY).slice(0, 12 + 1 + 5 + 1 + 3); // ends inside the second label
  assert.deepEqual(decodeDnsQuery(cut), { name: 'exfil.tas', qtype: null, truncated: true });
});

test('decodeDnsQuery: hostile bytes in labels are escaped, never emitted raw', () => {
  const hdr = '\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00';
  const q = decodeDnsQuery(`${hdr}\x07a\x1b[31mb\x03c.d\x00\x00\x10\x00\x01`);
  assert.equal(q.name, 'a\\x1b[31mb.c\\.d');
  assert.equal(q.qtype, 'TXT');
  assert.ok(!/[\x00-\x1f\x7f]/.test(q.name));
});

test('sendPayloads: sendto, and every iov_base inside sendmmsg', () => {
  const to = splitArgs(`21<socket:[1]>, ${AAAA_QUERY}, 49, MSG_NOSIGNAL, NULL, 0`);
  assert.equal(sendPayloads('sendto', to).length, 1);
  const mm = splitArgs(`21<socket:[1]>, [{msg_hdr={msg_name=NULL, msg_namelen=0, msg_iov=[{iov_base=${A_QUERY}, iov_len=49}], msg_iovlen=1}, msg_len=49}, {msg_hdr={msg_name=NULL, msg_namelen=0, msg_iov=[{iov_base=${AAAA_QUERY}, iov_len=49}], msg_iovlen=1}}], 2, MSG_NOSIGNAL`);
  assert.deepEqual(sendPayloads('sendmmsg', mm).map((p) => decodeDnsQuery(p).qtype), ['A', 'AAAA']);
  assert.deepEqual(sendPayloads('write', mm), []);
});

// The shape of the hostile fixture's DNS lookup: the socket is connect()ed to the stub resolver, then the
// queries go out with sendmmsg and sendto without an explicit destination.
const DNS_TRACE = `
20    00:00:00.000100 execve("/bin/sh", ["/bin/sh", "-c", "node postinstall.js"], 0x1 /* 3 vars */) = 0
20    00:00:00.000200 socket(AF_INET, SOCK_DGRAM|SOCK_CLOEXEC|SOCK_NONBLOCK, IPPROTO_IP) = 21<socket:[46266]>
20    00:00:00.000300 connect(21<socket:[46266]>, {sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("127.0.0.53")}, 16) = 0
20    00:00:00.000400 sendmmsg(21<UDP:[127.0.0.1:41234->127.0.0.53:53]>, [{msg_hdr={msg_name=NULL, msg_namelen=0, msg_iov=[{iov_base=${A_QUERY}, iov_len=49}], msg_iovlen=1, msg_controllen=0, msg_flags=0}, msg_len=49}, {msg_hdr={msg_name=NULL, msg_namelen=0, msg_iov=[{iov_base=${AAAA_QUERY}, iov_len=49}], msg_iovlen=1, msg_controllen=0, msg_flags=0}}], 2, MSG_NOSIGNAL) = 1
20    00:00:00.000500 sendto(21<UDP:[127.0.0.1:41234->127.0.0.53:53]>, ${AAAA_QUERY}, 49, MSG_NOSIGNAL, NULL, 0) = 49
20    00:00:00.000600 sendmmsg(21<UDP:[127.0.0.1:41234->127.0.0.53:53]>, [{msg_hdr={msg_name=NULL, msg_namelen=0, msg_iov=[{iov_base=${A_QUERY}, iov_len=49}], msg_iovlen=1, msg_controllen=0, msg_flags=0}, msg_len=49}], 1, MSG_NOSIGNAL) = 1
20    00:00:00.000700 +++ exited with 0 +++
`;
const CTX = { traceScope: 'scripts', workDir: '/work', scriptsRun: [{ pid: 20, package: 'evil-dep', event: 'postinstall' }] };

test('normalizer: DNS names are recorded with origin, resolver and counts', () => {
  const ev = normalizeTrace(DNS_TRACE, CTX);
  assert.equal(ev.stats.unparsedLines, 0);
  const byType = Object.fromEntries(ev.dns.map((d) => [d.qtype, d]));
  assert.equal(byType.A.name, 'exfil.taster.invalid');
  // sendmmsg carried A+AAAA but returned 1, so only the A went out; glibc re-sent the AAAA with sendto.
  assert.equal(byType.A.count, 2);
  assert.equal(byType.AAAA.count, 1);
  assert.equal(byType.A.resolver, '127.0.0.53:53');   // learned from connect(), the sends carry no address
  assert.equal(byType.A.origin, 'lifecycle:evil-dep:postinstall');
  assert.equal(byType.A.ok, true);
});

test('report: the dns lookups flag shows the name, one line per name with its record types', () => {
  const report = renderReport(normalizeTrace(DNS_TRACE, CTX));
  assert.match(report, /dns lookups:\s+exfil\.taster\.invalid \(A, AAAA\)/);
  assert.match(report, /A\s+exfil\.taster\.invalid\s+via 127\.0\.0\.53:53\s+x2/);
});

test('sendmmsg: only as many messages as the return value says were sent are counted', () => {
  const mm = splitArgs(`21<socket:[1]>, [{msg_hdr={msg_name=NULL, msg_iov=[{iov_base=${A_QUERY}, iov_len=49}], msg_iovlen=1}, msg_len=49}, {msg_hdr={msg_name=NULL, msg_iov=[{iov_base=${AAAA_QUERY}, iov_len=49}], msg_iovlen=1}}], 2, MSG_NOSIGNAL`);
  assert.deepEqual(sendPayloads('sendmmsg', mm, 1).map((p) => decodeDnsQuery(p).qtype), ['A']);
  assert.deepEqual(sendPayloads('sendmmsg', mm, 2).map((p) => decodeDnsQuery(p).qtype), ['A', 'AAAA']);
  assert.equal(sendPayloads('sendmmsg', mm, -1).length, 2); // failed: nothing sent, but the attempt is kept
});

test('sendmsg: a query split across buffers is reassembled', () => {
  const q = decodeString(A_QUERY);
  const cut = (b) => b.replace(/[\\"]/g, (c) => `\\${c}`);
  const msg = splitArgs(`5<socket:[1]>, {msg_name=NULL, msg_iov=[{iov_base="${cut(q.slice(0, 14))}", iov_len=14}, {iov_base="${cut(q.slice(14))}", iov_len=${q.length - 14}}], msg_iovlen=2}, 0`);
  assert.equal(decodeDnsQuery(sendPayloads('sendmsg', msg)[0]).name, 'exfil.taster.invalid');
});

test('a failed send is still recorded, marked failed', () => {
  const trace = DNS_TRACE.replace('2, MSG_NOSIGNAL) = 1', '2, MSG_NOSIGNAL) = -1 ENETUNREACH (Network is unreachable)');
  const ev = normalizeTrace(trace, CTX);
  assert.ok(ev.dns.some((d) => d.ok === false && d.qtype === 'A'));
});

test('sendmsg/sendmmsg with an explicit msg_name record their destination as network activity', () => {
  const trace = `
20    00:00:00.000100 execve("/bin/sh", ["sh"], 0x1 /* 1 var */) = 0
20    00:00:00.000200 socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP) = 5<socket:[9]>
20    00:00:00.000300 sendmsg(5<socket:[9]>, {msg_name={sa_family=AF_INET, sin_port=htons(5353), sin_addr=inet_addr("198.51.100.7")}, msg_namelen=16, msg_iov=[{iov_base="hi", iov_len=2}], msg_iovlen=1, msg_controllen=0, msg_flags=0}, 0) = 2
`;
  const ev = normalizeTrace(trace, { workDir: '/work' });
  const n = ev.network.find((x) => x.kind === 'sendmsg');
  assert.equal(n.address, '198.51.100.7');
  assert.equal(n.port, 5353);
  assert.equal(n.protocol, 'udp');
});

test('a DNS query on a non-standard port is still decoded (detection does not trust port 53)', () => {
  const trace = `
20    00:00:00.000100 execve("/bin/sh", ["sh"], 0x1 /* 1 var */) = 0
20    00:00:00.000200 sendto(5<socket:[9]>, ${A_QUERY}, 49, 0, {sa_family=AF_INET, sin_port=htons(5353), sin_addr=inet_addr("198.51.100.7")}, 16) = 49
`;
  const ev = normalizeTrace(trace, { workDir: '/work' });
  assert.equal(ev.dns[0].resolver, '198.51.100.7:5353');
});
