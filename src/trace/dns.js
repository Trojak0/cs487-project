// DNS names from raw send payloads.
//
// A program that "phones home" by DNS never opens a TCP connection to the attacker: it asks the resolver
// for a name the attacker controls, and the name itself carries the message (DNS tunneling, e.g.
// <stolen-data>.evil.example). The only trace is the query inside the send syscall's payload, so we decode it.
//
// Wire format of a query: a 12-byte header, then the name as length-prefixed labels ending in a 0 byte
// (\5exfil\6taster\7invalid\0 = exfil.taster.invalid), then 2 bytes of type and 2 of class.
// Everything here is attacker-controlled text, so output is escaped and nothing is trusted.
import { decodeString } from './parse.js';

const QTYPES = { 1: 'A', 2: 'NS', 5: 'CNAME', 6: 'SOA', 12: 'PTR', 15: 'MX', 16: 'TXT', 28: 'AAAA', 33: 'SRV', 65: 'HTTPS', 255: 'ANY' };
const MAX_NAME = 255;

/** One byte of a label as safe text. Printable ASCII stays; the rest (and '.' or '\\' inside a label) is escaped. */
function labelChar(c) {
  if (c >= 0x21 && c <= 0x7e && c !== 0x2e && c !== 0x5c) return String.fromCharCode(c);
  if (c === 0x2e) return '\\.';
  if (c === 0x5c) return '\\\\';
  return `\\x${c.toString(16).padStart(2, '0')}`;
}

/**
 * @param {string} bytes  the payload, one character per byte (what decodeString returns)
 * @returns {{ name: string, qtype: string|null, truncated: boolean } | null}  null if this is not a DNS query.
 *   truncated: the payload ended (strace caps strings at -s 256) before the name did.
 */
export function decodeDnsQuery(bytes) {
  if (typeof bytes !== 'string' || bytes.length < 13 || /[^\x00-\xff]/.test(bytes)) return null;
  const at = (i) => bytes.charCodeAt(i);
  if (at(2) & 0x80) return null;                 // QR bit set: a response, not a query
  if (((at(2) >> 3) & 0x0f) !== 0) return null;  // opcode must be a standard query
  if (((at(4) << 8) | at(5)) !== 1) return null; // exactly one question

  const labels = [];
  let o = 12;
  let wire = 1; // the terminating zero byte
  for (;;) {
    if (o >= bytes.length) return labels.length ? { name: labels.join('.'), qtype: null, truncated: true } : null;
    const len = at(o++);
    if (len === 0) break;
    if (len > 63) return null;                   // compression pointers and reserved forms do not appear in queries
    wire += len + 1;
    if (wire > MAX_NAME) return null;
    const take = Math.min(len, bytes.length - o);
    labels.push([...bytes.slice(o, o + take)].map((ch) => labelChar(ch.charCodeAt(0))).join(''));
    o += take;
    if (take < len) return { name: labels.join('.'), qtype: null, truncated: true };
  }
  const name = labels.length ? labels.join('.') : '.';
  if (o + 2 > bytes.length) return { name, qtype: null, truncated: false };
  const code = (at(o) << 8) | at(o + 1);
  return { name, qtype: QTYPES[code] ?? `TYPE${code}`, truncated: false };
}

/**
 * The payloads carried by one send-family syscall, decoded from strace's text. One entry per message.
 * sendto/send: the second argument. sendmsg: the message's buffers joined (a query may be split across them).
 * sendmmsg: one entry per message in the batch. The return value is how many were actually sent, and the
 * rest were not (glibc re-sends them separately), so only those are returned; on failure nothing was
 * sent but the attempt is kept, so every message is returned.
 * @param {string} name  syscall name
 * @param {string[]} args  split arguments
 * @param {number} [result]  the syscall's return value, if known
 * @returns {string[]}
 */
export function sendPayloads(name, args, result = Infinity) {
  if (name === 'send' || name === 'sendto') {
    const p = decodeString(args[1]);
    return p === null ? [] : [p];
  }
  if (name === 'sendmsg') return [joinBuffers(args[1])];
  if (name === 'sendmmsg') {
    const messages = (args[1] ?? '').split('{msg_hdr=').slice(1);
    return (result >= 0 ? messages.slice(0, result) : messages).map(joinBuffers);
  }
  return [];
}

function joinBuffers(text) {
  let out = '';
  for (const m of (text ?? '').matchAll(/iov_base=("(?:[^"\\]|\\.)*")/g)) out += decodeString(m[1]) ?? '';
  return out;
}
