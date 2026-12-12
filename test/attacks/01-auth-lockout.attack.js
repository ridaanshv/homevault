'use strict';

// Category A + H: login brute force, lockout bypasses, and what req.ip really is behind a
// tailscale-serve-like proxy.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { createSandbox, defineIntegrityTest } = require('./harness');
const { createProxyMimic } = require('./proxy-mimic');

const PORT = 3101;
const PROXY_PORT = 3151;
const APPEND_PROXY_PORT = 3152;
const WRONG = 'definitely-not-the-password';

function attempt(sb, { port, headers, password = WRONG, pathName = '/auth/login' } = {}) {
  return sb.request(pathName, { method: 'POST', csrf: true, body: { password }, headers, port });
}

test('[A1a] Lockout, direct: 6th wrong password from one client is blocked (429)', async (t) => {
  const sb = await createSandbox({ port: PORT, label: 'A1a' });
  try {
    const statuses = [];
    for (let i = 0; i < 6; i++) statuses.push((await attempt(sb)).status);
    t.diagnostic(`statuses for attempts 1-6: ${statuses.join(',')}`);
    assert.equal(statuses[5], 429, `attempt 6 returned ${statuses[5]}`);
  } finally {
    await sb.close();
  }
});

test('[A1b] Lockout bypass, direct to 127.0.0.1: rotating spoofed X-Forwarded-For', async (t) => {
  const sb = await createSandbox({ port: PORT, label: 'A1b' });
  try {
    const statuses = [];
    for (let i = 1; i <= 8; i++) {
      statuses.push((await attempt(sb, { headers: { 'X-Forwarded-For': `198.51.100.${i}` } })).status);
    }
    const ips = sb.readAudit().parsed.filter((e) => e.event === 'login_failure').map((e) => e.ip);
    t.diagnostic(`statuses 1-8: ${statuses.join(',')}`);
    t.diagnostic(`audit login_failure ips: ${ips.join(',')}`);
    assert.ok(statuses.slice(5).includes(429), `attack worked: attempts 6-8 got ${statuses.slice(5).join(',')} (no lockout)`);
  } finally {
    await sb.close();
  }
});

test('[H1] Proof: what req.ip is (direct, overwrite-proxy, append-proxy)', async (t) => {
  const sb = await createSandbox({ port: PORT, label: 'H1' });
  const over = await createProxyMimic({ listenPort: PROXY_PORT, targetPort: PORT, mode: 'overwrite' });
  const app = await createProxyMimic({ listenPort: APPEND_PROXY_PORT, targetPort: PORT, mode: 'append' });
  try {
    await attempt(sb);
    await attempt(sb, { headers: { 'X-Forwarded-For': '203.0.113.50' } });
    await attempt(sb, { port: over.port, headers: { 'X-Mimic-Peer': '100.101.102.103', 'X-Forwarded-For': '203.0.113.66' } });
    await attempt(sb, { port: app.port, headers: { 'X-Mimic-Peer': '100.101.102.104', 'X-Forwarded-For': '203.0.113.77' } });
    const ips = sb.readAudit().parsed.filter((e) => e.event === 'login_failure').map((e) => e.ip);
    t.diagnostic(`direct, no XFF               -> req.ip=${ips[0]}`);
    t.diagnostic(`direct, XFF 203.0.113.50     -> req.ip=${ips[1]}`);
    t.diagnostic(`overwrite proxy, peer .103, client XFF spoof 203.0.113.66 -> req.ip=${ips[2]}`);
    t.diagnostic(`append proxy,    peer .104, client XFF spoof 203.0.113.77 -> req.ip=${ips[3]}`);
    assert.equal(ips[2], '100.101.102.103', 'through overwrite proxy req.ip must be the tailnet peer');
    assert.equal(ips[3], '100.101.102.104', 'through append proxy req.ip must be the proxy-added peer');
  } finally {
    await over.close();
    await app.close();
    await sb.close();
  }
});

test('[A1c] Lockout through proxy mimic: one tailnet peer rotating spoofed XFF is still blocked', async (t) => {
  const sb = await createSandbox({ port: PORT, label: 'A1c' });
  const proxy = await createProxyMimic({ listenPort: PROXY_PORT, targetPort: PORT, mode: 'overwrite' });
  try {
    const statuses = [];
    for (let i = 1; i <= 7; i++) {
      statuses.push((await attempt(sb, {
        port: proxy.port,
        headers: { 'X-Mimic-Peer': '100.64.0.10', 'X-Forwarded-For': `198.51.100.${i}` }
      })).status);
    }
    t.diagnostic(`statuses 1-7: ${statuses.join(',')}`);
    assert.equal(statuses[5], 429, `attempt 6 returned ${statuses[5]}`);
  } finally {
    await proxy.close();
    await sb.close();
  }
});

test('[A1d] Owner lock-out DoS: strangers on the tailnet trip the global limiter, owner then logs in', async (t) => {
  const sb = await createSandbox({ port: PORT, label: 'A1d' });
  const proxy = await createProxyMimic({ listenPort: PROXY_PORT, targetPort: PORT, mode: 'overwrite' });
  try {
    const strangerStatuses = [];
    for (let peer = 1; peer <= 4; peer++) {
      for (let i = 0; i < 5; i++) {
        strangerStatuses.push((await attempt(sb, { port: proxy.port, headers: { 'X-Mimic-Peer': `100.64.1.${peer}` } })).status);
      }
    }
    const owner = await sb.login(sb.password, { port: proxy.port, headers: { 'X-Mimic-Peer': '100.64.9.9' } });
    t.diagnostic(`20 stranger attempts from 4 peers: ${strangerStatuses.join(',')}`);
    t.diagnostic(`owner (correct password, new peer) -> ${owner.res.status} ${owner.res.text.slice(0, 100)}`);
    assert.equal(owner.res.status, 200, `attack worked: owner got ${owner.res.status}, locked out by strangers`);
  } finally {
    await proxy.close();
    await sb.close();
  }
});

test('[A1e] Lockout race: 20 parallel wrong passwords from one client, at most 5 evaluated', async (t) => {
  const sb = await createSandbox({ port: PORT, label: 'A1e' });
  try {
    const results = await Promise.all(Array.from({ length: 20 }, () => attempt(sb)));
    const counts = {};
    for (const r of results) counts[r.status] = (counts[r.status] || 0) + 1;
    t.diagnostic(`status counts: ${JSON.stringify(counts)}`);
    assert.ok((counts[401] || 0) <= 5, `attack worked: ${counts[401]} passwords were evaluated`);
  } finally {
    await sb.close();
  }
});

test('[A1f] Case / whitespace variants rejected; alternate endpoint spellings share the lockout', async (t) => {
  const sb = await createSandbox({ port: PORT, label: 'A1f' });
  try {
    const variants = [sb.password.toUpperCase(), ` ${sb.password}`, `${sb.password} `, `${sb.password}\n`];
    const vStatuses = [];
    for (const v of variants) vStatuses.push((await attempt(sb, { password: v })).status);
    const extra = [(await attempt(sb)).status, (await attempt(sb)).status];
    const alt1 = (await attempt(sb, { pathName: '/AUTH/LOGIN' })).status;
    const alt2 = (await attempt(sb, { pathName: '/auth/login/' })).status;
    t.diagnostic(`variants: ${vStatuses.join(',')}; then wrong: ${extra.join(',')}; /AUTH/LOGIN: ${alt1}; /auth/login/: ${alt2}`);
    assert.deepEqual(vStatuses, [401, 401, 401, 401]);
    assert.equal(alt1, 429);
    assert.equal(alt2, 429);
  } finally {
    await sb.close();
  }
});

defineIntegrityTest(test);
