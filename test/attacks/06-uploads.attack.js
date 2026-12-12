'use strict';

// Category D: upload session cap (200 sessions), chunk offset / size checks, multipart >16MB
// truncation check, and content-type spoofing.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { createSandbox, defineIntegrityTest } = require('./harness');

const PORT = 3106;

test('[D3a] Upload session flood (200 init calls without completing) is capped', async (t) => {
  const sb = await createSandbox({ port: PORT, label: 'D3a' });
  try {
    const { cookie } = await sb.login();
    const statuses = {};
    for (let i = 0; i < 200; i++) {
      const r = await sb.request('/api/uploads/init', {
        method: 'POST',
        csrf: true,
        cookie,
        body: { root: 'Files', fileName: `flood-${i}.bin`, totalSize: 1024 }
      });
      statuses[r.status] = (statuses[r.status] || 0) + 1;
    }
    const parts = sb.stagingParts().length;
    t.diagnostic(`200 init statuses: ${JSON.stringify(statuses)}; .part files on disk: ${parts}`);
    assert.ok(parts <= 64, `attack worked: ${parts} concurrent .part files created (unbounded sessions)`);
  } finally {
    await sb.close();
  }
});

test('[D3b] Oversize multipart chunk (>16 MB) is rejected, not silently truncated by busboy', async (t) => {
  const sb = await createSandbox({ port: PORT, label: 'D3b' });
  try {
    const { cookie } = await sb.login();
    const declaredSize = 17 * 1024 * 1024;
    const init = await sb.request('/api/uploads/init', {
      method: 'POST',
      csrf: true,
      cookie,
      body: { root: 'Files', fileName: 'big-multipart.bin', totalSize: declaredSize }
    });
    assert.equal(init.status, 201);
    const uploadId = init.json.uploadId;

    const boundary = '----HVBoundary' + crypto.randomBytes(8).toString('hex');
    const head = Buffer.from(
      `--${boundary}\r\nContent-Disposition: form-data; name="chunk"; filename="c.bin"\r\nContent-Type: application/octet-stream\r\n\r\n`,
      'utf8'
    );
    const tail = Buffer.from(`\r\n--${boundary}--\r\n`, 'utf8');
    const payload = Buffer.alloc(declaredSize, 0x41);
    const body = Buffer.concat([head, payload, tail]);

    const ch = await sb.request(`/api/uploads/${uploadId}/chunk`, {
      method: 'PATCH',
      csrf: true,
      cookie,
      headers: {
        'Content-Type': `multipart/form-data; boundary=${boundary}`,
        'X-Chunk-Offset': '0'
      },
      body
    });
    t.diagnostic(`17MB multipart chunk -> status=${ch.status} body=${ch.text.slice(0, 120)}`);
    assert.equal(ch.status, 413, `attack worked: 17MB multipart chunk returned ${ch.status} (${ch.text.slice(0, 80)}) instead of 413`);
  } finally {
    await sb.close();
  }
});

test('[D4] Chunk manipulation: negative/wrong offset, oversize chunk, premature complete, predicted ID', async (t) => {
  const sb = await createSandbox({ port: PORT, label: 'D4' });
  try {
    const { cookie } = await sb.login();
    const init = await sb.request('/api/uploads/init', {
      method: 'POST',
      csrf: true,
      cookie,
      body: { root: 'Files', fileName: 'chunktest.bin', totalSize: 10 }
    });
    assert.equal(init.status, 201);
    const id = init.json.uploadId;

    const wrongOffset = await sb.request(`/api/uploads/${id}/chunk`, {
      method: 'PATCH', csrf: true, cookie,
      headers: { 'Content-Type': 'application/octet-stream', 'X-Chunk-Offset': '5' },
      body: Buffer.from('hello')
    });
    const negOffset = await sb.request(`/api/uploads/${id}/chunk`, {
      method: 'PATCH', csrf: true, cookie,
      headers: { 'Content-Type': 'application/octet-stream', 'X-Chunk-Offset': '-1' },
      body: Buffer.from('h')
    });
    const premature = await sb.request(`/api/uploads/${id}/complete`, { method: 'POST', csrf: true, cookie });
    const fakeId = await sb.request(`/api/uploads/${crypto.randomUUID()}/status`, { cookie });

    // Re-init after premature complete cleaned up the first session
    const init2 = await sb.request('/api/uploads/init', {
      method: 'POST', csrf: true, cookie,
      body: { root: 'Files', fileName: 'chunktest2.bin', totalSize: 4 }
    });
    const oversize = await sb.request(`/api/uploads/${init2.json.uploadId}/chunk`, {
      method: 'PATCH', csrf: true, cookie,
      headers: { 'Content-Type': 'application/octet-stream', 'X-Chunk-Offset': '0' },
      body: Buffer.from('0123456789')
    });
    const partsLeft = sb.stagingParts().length;
    t.diagnostic(`wrongOffset=${wrongOffset.status} negOffset=${negOffset.status} prematureComplete=${premature.status} fakeId=${fakeId.status} oversizeChunk=${oversize.status} leftoverParts=${partsLeft}`);
    assert.equal(wrongOffset.status, 409);
    assert.equal(negOffset.status, 400);
    assert.equal(premature.status, 400);
    assert.equal(fakeId.status, 404);
    assert.equal(oversize.status, 413);
    assert.equal(partsLeft, 0);
  } finally {
    await sb.close();
  }
});

test('[D1] Double extensions & HTML disguised as .jpg served safely with nosniff + attachment/CSP', async (t) => {
  const sb = await createSandbox({ port: PORT, label: 'D1' });
  try {
    const { cookie } = await sb.login();
    await sb.uploadFile(cookie, { fileName: 'pic.jpg.html', content: '<script>alert(1)</script>' });
    await sb.uploadFile(cookie, { fileName: 'disguised.jpg', content: '<!doctype html><script>alert(1)</script>' });

    const r1 = await sb.request('/api/files/download?root=Files&path=pic.jpg.html&inline=1', { cookie });
    const r2 = await sb.request('/api/files/download?root=Files&path=disguised.jpg&inline=1', { cookie });
    t.diagnostic(`pic.jpg.html: ct=${r1.headers['content-type']} cd=${r1.headers['content-disposition']} nosniff=${r1.headers['x-content-type-options']}`);
    t.diagnostic(`disguised.jpg: ct=${r2.headers['content-type']} cd=${r2.headers['content-disposition']} nosniff=${r2.headers['x-content-type-options']}`);
    assert.equal(r1.headers['content-type'], 'application/octet-stream');
    assert.match(String(r1.headers['content-disposition']), /^attachment/);
    assert.equal(r2.headers['x-content-type-options'], 'nosniff');
  } finally {
    await sb.close();
  }
});

defineIntegrityTest(test);
