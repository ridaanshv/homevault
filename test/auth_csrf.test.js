'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');
const os = require('node:os');
const crypto = require('node:crypto');

const { createApp } = require('../src/app');
const { hashPassword } = require('../src/auth');

function makeTemp(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function request(baseUrl, reqPath, options = {}) {
  const url = new URL(reqPath, baseUrl);
  const method = options.method || 'GET';
  const headers = Object.assign({ Connection: 'close' }, options.headers || {});
  let bodyBuf = null;
  if (options.body) {
    bodyBuf = Buffer.from(typeof options.body === 'string' ? options.body : JSON.stringify(options.body));
    headers['Content-Type'] = 'application/json';
    headers['Content-Length'] = String(bodyBuf.length);
  }

  return new Promise((resolve, reject) => {
    const req = http.request(url, { method, headers }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        resolve({
          status: res.statusCode,
          headers: res.headers,
          text: Buffer.concat(chunks).toString('utf8')
        });
      });
    });
    req.on('error', reject);
    if (bodyBuf) req.write(bodyBuf);
    req.end();
  });
}

test('Authentication and CSRF gatekeeper: every /api route returns 401 without session, and non-GET without CSRF returns 403', async (t) => {
  const tempBase = makeTemp('hv-auth-csrf-');
  const tempShare = path.join(tempBase, 'ShareDir');
  const tempData = path.join(tempBase, 'DataDir');
  fs.mkdirSync(tempShare, { recursive: true });
  fs.mkdirSync(tempData, { recursive: true });

  const testPassword = 'auth-csrf-test-password';
  const passwordHash = hashPassword(testPassword);
  const sessionSecret = crypto.randomBytes(32).toString('hex');

  const testConfig = {
    port: 0,
    host: '127.0.0.1',
    passwordHash,
    sessionSecret,
    roots: new Map([
      ['Docs', {
        name: 'Docs',
        configuredPath: tempShare,
        realPath: tempShare
      }]
    ]),
    dataDir: tempData,
    envPath: path.join(tempBase, '.env'),
    maxUploadBytes: 10 * 1024 * 1024,
    minFreeDiskBytes: 50 * 1024 * 1024,
    searchMaxEntries: 1000,
    searchRescanMs: 60000
  };

  const appInstance = createApp(testConfig);
  const server = http.createServer(appInstance.app);
  await new Promise((res) => server.listen(0, '127.0.0.1', res));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;

  try {
    const routesToTest = [
      { method: 'GET', path: '/api/roots' },
      { method: 'GET', path: '/api/files/list?root=Docs&path=' },
      { method: 'POST', path: '/api/files/mkdir', body: { root: 'Docs', name: 'NewFolder' } },
      { method: 'POST', path: '/api/files/rename', body: { root: 'Docs', oldPath: 'a', newName: 'b' } },
      { method: 'POST', path: '/api/files/move', body: { fromRoot: 'Docs', fromPath: 'a', toRoot: 'Docs', toParent: '' } },
      { method: 'POST', path: '/api/files/delete', body: { root: 'Docs', path: 'a' } },
      { method: 'GET', path: '/api/files/download?root=Docs&path=test.txt' },
      { method: 'GET', path: '/api/files/zip?root=Docs&path=' },
      { method: 'GET', path: '/api/files/zip-batch?root=Docs&paths=%5B%22test.txt%22%5D' },
      { method: 'GET', path: '/api/files/text?root=Docs&path=test.txt' },
      { method: 'POST', path: '/api/files/text', body: { root: 'Docs', path: 'test.txt', content: 'abc' } },
      { method: 'POST', path: '/api/uploads/init', body: { root: 'Docs', parentPath: '', fileName: 'up.txt', totalSize: 10 } },
      { method: 'POST', path: '/api/uploads/chunk', body: {} },
      { method: 'POST', path: '/api/uploads/complete', body: { uploadId: 'xyz' } },
      { method: 'POST', path: '/api/uploads/abort', body: { uploadId: 'xyz' } },
      { method: 'GET', path: '/api/trash?root=Docs' },
      { method: 'POST', path: '/api/trash/restore', body: { trashId: 'xyz' } },
      { method: 'POST', path: '/api/trash/delete', body: { trashId: 'xyz' } },
      { method: 'POST', path: '/api/trash/empty', body: { root: 'Docs' } },
      { method: 'GET', path: '/api/search?q=test' },
      { method: 'GET', path: '/api/explorer-connector/download' },
      { method: 'GET', path: '/api/pins' },
      { method: 'POST', path: '/api/pins', body: { root: 'Docs', path: '' } },
      { method: 'DELETE', path: '/api/pins', body: { root: 'Docs', path: '' } }
    ];

    // 1. Verify 401 without session
    for (const r of routesToTest) {
      const res = await request(baseUrl, r.path, {
        method: r.method,
        headers: { 'X-Vault-CSRF': '1' },
        body: r.body
      });
      assert.equal(res.status, 401, `Unauthenticated ${r.method} ${r.path} must return 401, got ${res.status}`);
    }

    // 2. Log in and get valid session cookie
    const loginRes = await request(baseUrl, '/auth/login', {
      method: 'POST',
      headers: { 'X-Vault-CSRF': '1' },
      body: { password: testPassword }
    });
    assert.equal(loginRes.status, 200);
    const authCookie = (loginRes.headers['set-cookie'] || []).map((c) => c.split(';')[0]).join('; ');

    // 3. Verify non-GET requests without CSRF return 403
    const nonGetRoutes = routesToTest.filter((r) => r.method !== 'GET' && r.method !== 'HEAD');
    for (const r of nonGetRoutes) {
      const res = await request(baseUrl, r.path, {
        method: r.method,
        headers: { Cookie: authCookie }, // No CSRF header!
        body: r.body
      });
      assert.equal(res.status, 403, `State-changing ${r.method} ${r.path} without CSRF header must return 403, got ${res.status}`);
    }
  } finally {
    await new Promise((res) => server.close(res));
    if (appInstance.searchIndex && appInstance.searchIndex.stop) {
      appInstance.searchIndex.stop();
    }
    fs.rmSync(tempBase, { recursive: true, force: true });
  }
});
