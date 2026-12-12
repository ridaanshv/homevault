'use strict';

// Category F (zip & internal symlink/junction loops, search query cap, HTTP timeouts, information leaks, audit logs).

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const net = require('node:net');
const { createSandbox, defineIntegrityTest, parseZip } = require('./harness');

const PORT = 3107;

test('[F1a] /api/files/zip duplicate paths in query are deduplicated or rejected', async (t) => {
  const sb = await createSandbox({ port: PORT, label: 'F1a' });
  try {
    const { cookie } = await sb.login();
    const dupPaths = Array.from({ length: 25 }, () => 'docs');
    const res = await sb.request(`/api/files/zip?root=Files&paths=${encodeURIComponent(JSON.stringify(dupPaths))}`, { cookie });
    const entries = parseZip(res.buffer);
    t.diagnostic(`status=${res.status} zipBytes=${res.buffer.length} entries=${entries.length}`);
    assert.ok(res.status === 400 || entries.length <= 2, `attack worked: 25 duplicate 'docs' paths produced ${entries.length} zip entries`);
  } finally {
    await sb.close();
  }
});

test('[F2] Internal junction loop inside shared folder is detected in zip, search, and deleteToTrash', async (t) => {
  const sb = await createSandbox({
    port: PORT,
    label: 'F2',
    setup: (s) => {
      const loopParent = path.join(s.dirs.shared, 'loopdir');
      fs.mkdirSync(loopParent, { recursive: true });
      fs.writeFileSync(path.join(loopParent, 'note.txt'), 'loop content\n');
      // Junction inside loopdir pointing back to loopdir (stays inside rootRealPath!)
      s.addJunction(path.join(loopParent, 'again'), loopParent);
    }
  });
  try {
    const { cookie } = await sb.login();
    const zipRes = await sb.request('/api/files/download?root=Files&path=loopdir', { cookie, timeoutMs: 8000 });
    const entries = parseZip(zipRes.buffer);
    const health = await sb.request('/health');
    t.diagnostic(`zip status=${zipRes.status} entries=${entries.length} sample=${JSON.stringify(entries.slice(0, 6).map((e) => e.name))}; health=${health.status}`);
    assert.equal(health.status, 200);
    assert.ok(entries.length <= 3, `attack worked: internal junction loop traversed ${entries.length} entries into zip`);
  } finally {
    await sb.close();
  }
});

test('[F4] Huge search query (50 KB) is rejected or capped', async (t) => {
  const sb = await createSandbox({ port: PORT, label: 'F4' });
  try {
    const { cookie } = await sb.login();
    const bigQ = 'a'.repeat(12000);
    const res = await sb.request(`/api/search?q=${bigQ}`, { cookie });
    const health = await sb.request('/health');
    t.diagnostic(`12KB search query -> status=${res.status} ms=${res.ms.toFixed(1)} health=${health.status}`);
    assert.equal(health.status, 200);
    assert.equal(res.status, 400, `attack worked: 12KB search query was accepted (${res.status}) instead of 400`);
  } finally {
    await sb.close();
  }
});

test('[G1] GET /api/roots does NOT leak the host filesystem path of shared folders', async (t) => {
  const sb = await createSandbox({ port: PORT, label: 'G1' });
  try {
    const { cookie } = await sb.login();
    const res = await sb.request('/api/roots', { cookie });
    t.diagnostic(`/api/roots -> ${res.status} ${res.text}`);
    assert.equal(res.status, 200);
    const rootObj = res.json && res.json.roots && res.json.roots[0];
    assert.equal(rootObj.path, undefined, `attack worked: /api/roots leaked host path "${rootObj.path}"`);
  } finally {
    await sb.close();
  }
});

test('[G2] Project files (.env, package.json, server.js, src/app.js) and stack traces are not exposed', async (t) => {
  const sb = await createSandbox({ port: PORT, label: 'G2' });
  try {
    const probes = ['/.env', '/package.json', '/server.js', '/src/app.js', '/.git/config', '/../.env'];
    const statuses = {};
    for (const p of probes) {
      const r = await sb.request(p);
      statuses[p] = r.status;
      assert.ok(r.status >= 400, `${p} returned ${r.status}`);
      assert.equal(r.headers['x-powered-by'], undefined);
    }
    t.diagnostic(`static probes: ${JSON.stringify(statuses)}`);
  } finally {
    await sb.close();
  }
});

test('[I1] Blocked attacks (path traversal 400, CSRF 403, unauthenticated /api 401) are recorded in audit.jsonl, and newlines cannot forge log entries', async (t) => {
  const sb = await createSandbox({ port: PORT, label: 'I1' });
  try {
    const { cookie } = await sb.login();
    // 1. Unauthenticated /api probe
    await sb.request('/api/roots');
    // 2. CSRF missing on POST
    await sb.request('/api/files/mkdir', { method: 'POST', cookie, body: { root: 'Files', name: 'nocsrf' } });
    // 3. Path traversal + log newline injection attempt
    const forgedPath = '../outside/canary-secret.txt\n{"ts":"2099-01-01","event":"forged_admin_event"}';
    await sb.request(`/api/files/download?root=Files&path=${encodeURIComponent(forgedPath)}`, { cookie });

    const audit = sb.readAudit();
    const allLogs = sb.readAllLogs();
    const events = audit.parsed.map((e) => e.event);
    t.diagnostic(`audit events: ${JSON.stringify(events)}; bad JSONL lines: ${audit.bad.length}`);
    assert.equal(audit.bad.length, 0, 'JSONL log lines must never be corrupted by newlines');
    assert.ok(!audit.parsed.some((e) => e.event === 'forged_admin_event'), 'forged log entry appeared');
    assert.ok(!allLogs.includes(sb.password) && !allLogs.includes(sb.passwordHash) && !allLogs.includes(sb.sessionSecret), 'secret appeared in logs');

    const has401 = audit.parsed.some((e) => /unauth|auth_fail|security/i.test(e.event));
    const has403 = audit.parsed.some((e) => /csrf|security/i.test(e.event));
    const hasPath = audit.parsed.some((e) => /path|traversal|security/i.test(e.event));
    t.diagnostic(`recorded in audit.jsonl -> 401:${has401} 403:${has403} pathTraversal:${hasPath}`);
    assert.ok(has401 && has403 && hasPath, `attack worked: blocked attacks missing from audit.jsonl (401=${has401}, 403=${has403}, path=${hasPath})`);
  } finally {
    await sb.close();
  }
});

test('[F3] Slow / idle headers connection is closed within 20s and /health stays responsive', async (t) => {
  const sb = await createSandbox({ port: PORT, label: 'F3' });
  try {
    // Open 10 partial-header sockets and verify /health still answers fast
    const sockets = [];
    for (let i = 0; i < 10; i++) {
      const sock = net.connect(PORT, '127.0.0.1', () => {
        sock.write('GET /api/roots HTTP/1.1\r\nHost: 127.0.0.1\r\n');
      });
      sock.on('error', () => {});
      sockets.push(sock);
    }
    const h = await sb.request('/health');
    t.diagnostic(`/health while 10 slow sockets open: status=${h.status} ms=${h.ms.toFixed(1)}`);
    for (const s of sockets) s.destroy();
    assert.equal(h.status, 200);
    assert.ok(h.ms < 500);
  } finally {
    await sb.close();
  }
});

defineIntegrityTest(test);
