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

test('Path safety regression: all filesystem operations block traversal, encoding, ADS, device names, and out-of-root targets', async (t) => {
  const tempBase = makeTemp('hv-pathops-');
  const tempShare = path.join(tempBase, 'ShareDir');
  const tempData = path.join(tempBase, 'DataDir');
  const tempOutside = path.join(tempBase, 'OutsideDir');
  fs.mkdirSync(tempShare, { recursive: true });
  fs.mkdirSync(tempData, { recursive: true });
  fs.mkdirSync(tempOutside, { recursive: true });

  const outsideSecret = path.join(tempOutside, 'secret.txt');
  fs.writeFileSync(outsideSecret, 'CONFIDENTIAL_DATA_12345', 'utf8');

  const insideFile = path.join(tempShare, 'normal.txt');
  fs.writeFileSync(insideFile, 'Normal file content', 'utf8');

  const testPassword = 'path-test-password';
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

  // Log in
  const loginRes = await request(baseUrl, '/auth/login', {
    method: 'POST',
    headers: { 'X-Vault-CSRF': '1' },
    body: { password: testPassword }
  });
  const authCookie = (loginRes.headers['set-cookie'] || []).map((c) => c.split(';')[0]).join('; ');
  const authHeaders = { Cookie: authCookie, 'X-Vault-CSRF': '1' };

  const attackVectors = [
    '../secret.txt',
    '..\\secret.txt',
    '%2e%2e/secret.txt',
    '%252e%252e%252fsecret.txt',
    'C:\\Windows\\win.ini',
    '\\\\127.0.0.1\\c$\\secret.txt',
    'normal.txt\0.jpg',
    'normal.txt:stream',
    'CON'
  ];

  try {
    for (const vector of attackVectors) {
      // 1. Download
      const dlRes = await request(baseUrl, `/api/files/download?root=Docs&path=${encodeURIComponent(vector)}`, {
        headers: authHeaders
      });
      assert.ok(dlRes.status === 400 || dlRes.status === 404, `Download should fail for ${vector}, got ${dlRes.status}`);
      assert.ok(!dlRes.text.includes('CONFIDENTIAL_DATA'), `Download leaked outside data for ${vector}`);

      // 2. Thumbnail / inline
      const thumbRes = await request(baseUrl, `/api/files/download?root=Docs&path=${encodeURIComponent(vector)}&inline=1`, {
        headers: authHeaders
      });
      assert.ok(thumbRes.status === 400 || thumbRes.status === 404, `Thumbnail should fail for ${vector}, got ${thumbRes.status}`);

      // 3. Text read
      const textRes = await request(baseUrl, `/api/files/text?root=Docs&path=${encodeURIComponent(vector)}`, {
        headers: authHeaders
      });
      assert.ok(textRes.status === 400 || textRes.status === 404, `Text read should fail for ${vector}, got ${textRes.status}`);

      // 4. Delete
      const delRes = await request(baseUrl, '/api/files/delete', {
        method: 'POST',
        headers: authHeaders,
        body: { root: 'Docs', path: vector }
      });
      assert.ok(delRes.status === 400 || delRes.status === 404, `Delete should fail for ${vector}, got ${delRes.status}`);

      // 5. Rename
      const renRes = await request(baseUrl, '/api/files/rename', {
        method: 'POST',
        headers: authHeaders,
        body: { root: 'Docs', oldPath: vector, newName: 'renamed.txt' }
      });
      assert.ok(renRes.status === 400 || renRes.status === 404, `Rename should fail for ${vector}, got ${renRes.status}`);

      // 6. Zip single
      const zipRes = await request(baseUrl, `/api/files/zip?root=Docs&path=${encodeURIComponent(vector)}`, {
        headers: authHeaders
      });
      assert.ok(zipRes.status === 400 || zipRes.status === 404, `Zip single should fail for ${vector}, got ${zipRes.status}`);
    }

    // Verify outside file was never deleted or read
    assert.ok(fs.existsSync(outsideSecret), 'Outside file must remain untouched');
    assert.equal(fs.readFileSync(outsideSecret, 'utf8'), 'CONFIDENTIAL_DATA_12345');
  } finally {
    await new Promise((res) => server.close(res));
    if (appInstance.searchIndex && appInstance.searchIndex.stop) {
      appInstance.searchIndex.stop();
    }
    fs.rmSync(tempBase, { recursive: true, force: true });
  }
});
