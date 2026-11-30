// CLAUDE.md: "Fixtures are harmless simulations ... reserved addresses (RFC 5737 192.0.2.1, .invalid names)".
// This turns the rule into a check over EVERY fixture file, so a new fixture (or an edit) that names a real
// address or host fails here instead of being noticed by a reviewer, or never.
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('./fixtures/', import.meta.url));
const RESERVED_IP = /^(192\.0\.2|198\.51\.100|203\.0\.113)\.\d{1,3}$|^127\.0\.0\.1$|^0\.0\.0\.0$/;
const RESERVED_HOST = /(^|\.)(invalid|test|example|localhost)$|(^|\.)example\.(com|org|net)$/;

function* files(dir) {
  for (const f of readdirSync(dir)) {
    const p = join(dir, f);
    if (statSync(p).isDirectory()) yield* files(p); else yield p;
  }
}

/** Everything that looks like an IPv4 address or a URL/host with a real-looking TLD, per file. */
export function endpointsIn(text) {
  const ips = [...text.matchAll(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g)].map((m) => m[0]);
  const urls = [...text.matchAll(/\b[a-z][a-z0-9+.-]*:\/\/([A-Za-z0-9._-]+)/g)].map((m) => m[1]);
  const hosts = [...text.matchAll(/\b((?:[a-z0-9-]+\.)+(?:com|net|org|io|dev|xyz|ru|cn|info|biz|me|sh|app|cloud|tk|top|cc))\b/gi)].map((m) => m[1]);
  return { ips, hosts: [...urls, ...hosts] };
}

test('every fixture touches only reserved addresses and names', () => {
  let scanned = 0; let ipSeen = 0; let hostSeen = 0;
  for (const p of files(ROOT)) {
    if (!/\.(js|cjs|mjs|json|sh|md|txt)$/.test(p)) continue;
    scanned++;
    const { ips, hosts } = endpointsIn(readFileSync(p, 'utf8'));
    for (const ip of ips) { ipSeen++; assert.match(ip, RESERVED_IP, `${p}: ${ip} is not a reserved address`); }
    for (const h of hosts) { hostSeen++; assert.match(h, RESERVED_HOST, `${p}: ${h} is not a reserved name`); }
  }
  // Controls: the scan looked at real files and really sees the addresses the fixtures are known to use.
  assert.ok(scanned > 20, `scanned ${scanned} files`);
  assert.ok(ipSeen >= 1 && hostSeen >= 1, 'the scan finds the 192.0.2.1 and .invalid targets (so a pass is not an empty scan)');
});

test('the scanner flags real-looking endpoints (negative control)', () => {
  const bad = endpointsIn('net.connect({host:"8.8.8.8"}); fetch("https://evil.example.net/x"); dns.lookup("steal.cn")');
  assert.deepEqual(bad.ips, ['8.8.8.8']);
  assert.ok(bad.hosts.includes('steal.cn'));
  assert.ok(bad.ips.some((ip) => !RESERVED_IP.test(ip)));
  assert.ok(endpointsIn('x = "1.0.0"').ips.length === 0, 'version numbers are not addresses');
});
