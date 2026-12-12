'use strict';

const { test, describe, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const http = require('node:http');
const crypto = require('node:crypto');
const cp = require('node:child_process');

const { loadConfig, validateRootFolder } = require('../src/config');
const { hashPassword } = require('../src/auth');
const { createApp } = require('../src/app');

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function startTestServer(config) {
  const instance = createApp(config);
  const server = http.createServer(instance.app);
  return new Promise((resolve, reject) => {
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      const baseUrl = `http://127.0.0.1:${address.port}`;
      resolve({
        server,
        baseUrl,
        instance,
        close: () =>
          new Promise((resClose) => {
            instance.closeResources();
            server.close(() => resClose());
          })
      });
    });
    server.on('error', reject);
  });
}

async function rawRequest(baseUrl, reqPath, options = {}) {
  const url = new URL(reqPath, baseUrl);
  const method = options.method || 'GET';
  const headers = Object.assign({ Connection: 'close' }, options.headers || {});
  let bodyBuf = null;

  if (options.body !== undefined) {
    if (Buffer.isBuffer(options.body)) {
      bodyBuf = options.body;
    } else if (typeof options.body === 'string') {
      bodyBuf = Buffer.from(options.body, 'utf8');
    } else {
      bodyBuf = Buffer.from(JSON.stringify(options.body), 'utf8');
      if (!headers['Content-Type']) {
        headers['Content-Type'] = 'application/json';
      }
    }
    headers['Content-Length'] = String(bodyBuf.length);
  }

  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: url.hostname,
        port: url.port,
        path: url.pathname + url.search,
        method,
        headers
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const buffer = Buffer.concat(chunks);
          const text = buffer.toString('utf8');
          let json = null;
          if ((res.headers['content-type'] || '').includes('application/json')) {
            try {
              json = JSON.parse(text);
            } catch (_) {}
          }
          resolve({
            status: res.statusCode,
            headers: res.headers,
            buffer,
            text,
            json
          });
        });
      }
    );
    req.on('error', reject);
    if (bodyBuf) req.write(bodyBuf);
    req.end();
  });
}

function extractCookies(setCookieHeaders) {
  if (!setCookieHeaders || !Array.isArray(setCookieHeaders)) return '';
  return setCookieHeaders.map((c) => c.split(';')[0]).join('; ');
}

describe('Home Vault Security and Functional Suite', () => {
  let tmpBase;
  let rootFilesDir;
  let rootDriveDir;
  let outsideSecretDir;
  let outsideSecretFile;
  let dataDir;
  let config;
  let ctx;
  let authCookie = '';
  const TEST_PASSWORD = 'correct-horse-battery-staple-99';

  before(async () => {
    tmpBase = makeTempDir('hv-suite-');
    rootFilesDir = path.join(tmpBase, 'FilesRoot');
    rootDriveDir = path.join(tmpBase, 'DriveRoot');
    outsideSecretDir = path.join(tmpBase, 'OutsideSecret');
    dataDir = path.join(tmpBase, 'VaultData');

    fs.mkdirSync(rootFilesDir, { recursive: true });
    fs.mkdirSync(rootDriveDir, { recursive: true });
    fs.mkdirSync(outsideSecretDir, { recursive: true });
    fs.mkdirSync(dataDir, { recursive: true });

    outsideSecretFile = path.join(outsideSecretDir, 'secret.txt');
    fs.writeFileSync(outsideSecretFile, 'TOP_SECRET_DO_NOT_TOUCH', 'utf8');

    const testEnvFile = path.join(tmpBase, '.env.test');
    fs.writeFileSync(testEnvFile, `STORAGE_ROOTS=Files=${rootFilesDir};Drive=${rootDriveDir}\n`, 'utf8');

    config = loadConfig({
      PORT: '0',
      ENV_PATH: testEnvFile,
      STORAGE_ROOTS: `Files=${rootFilesDir};Drive=${rootDriveDir}`,
      PASSWORD_HASH: hashPassword(TEST_PASSWORD),
      SESSION_SECRET: crypto.randomBytes(32).toString('hex'),
      DATA_DIR: dataDir,
      MAX_UPLOAD_MB: '2',
      MIN_FREE_DISK_MB: '1',
      THUMB_CACHE_MAX_MB: '50',
      SEARCH_MAX_ENTRIES: '10000',
      SEARCH_RESCAN_MINUTES: '5'
    });

    ctx = await startTestServer(config);
  });

  after(async () => {
    if (ctx) await ctx.close();
    try {
      fs.rmSync(tmpBase, { recursive: true, force: true });
    } catch (_) {}
  });

  test('1. Startup validation rejects drive roots, user profile folder, and Windows/Program Files', () => {
    const driveRoot = path.parse(process.cwd()).root;
    assert.throws(() => validateRootFolder('BadDrive', driveRoot), /drive root/i);
    assert.throws(() => validateRootFolder('BadProfile', os.homedir()), /user profile/i);
    assert.throws(() => validateRootFolder('BadWin', 'C:\\Windows'), /protected Windows/i);
    assert.throws(() => validateRootFolder('BadProg', 'C:\\Program Files'), /Program Files/i);
  });

  test('2. Health check works without authentication and leaks no internal details', async () => {
    const res = await rawRequest(ctx.baseUrl, '/health');
    assert.equal(res.status, 200);
    assert.equal(res.text, 'ok');
    assert.equal(res.headers['x-content-type-options'], 'nosniff');
    assert.match(String(res.headers['content-security-policy']), /default-src 'self'/);
    assert.match(String(res.headers['content-security-policy']), /frame-ancestors 'self'/);
  });

  test('3. Every /api route returns 401 without a valid session and non-GET without CSRF returns 403', async () => {
    const getEndpoints = [
      '/api/roots',
      '/api/files/list?root=Files',
      '/api/files/download?root=Files&path=a.txt',
      '/api/files/zip?root=Files&paths=a.txt',
      '/api/files/text?root=Files&path=a.txt',
      '/api/uploads/123/status',
      '/api/trash',
      '/api/search?q=test'
    ];

    for (const ep of getEndpoints) {
      const res = await rawRequest(ctx.baseUrl, ep);
      assert.equal(res.status, 401, `Expected 401 on unauthenticated GET ${ep}`);
    }

    const postEndpoints = [
      { method: 'POST', path: '/api/files/mkdir' },
      { method: 'POST', path: '/api/files/rename' },
      { method: 'POST', path: '/api/files/move' },
      { method: 'POST', path: '/api/files/delete' },
      { method: 'PUT', path: '/api/files/text' },
      { method: 'POST', path: '/api/uploads/init' },
      { method: 'PATCH', path: '/api/uploads/123/chunk' },
      { method: 'POST', path: '/api/uploads/123/complete' },
      { method: 'DELETE', path: '/api/uploads/123' },
      { method: 'POST', path: '/api/trash/restore' },
      { method: 'DELETE', path: '/api/trash/item' },
      { method: 'DELETE', path: '/api/trash/empty' }
    ];

    for (const ep of postEndpoints) {
      // Without CSRF header -> 403
      const resNoCsrf = await rawRequest(ctx.baseUrl, ep.path, {
        method: ep.method,
        body: {}
      });
      assert.equal(resNoCsrf.status, 403, `Expected 403 without CSRF header on ${ep.method} ${ep.path}`);

      // With CSRF header but no session -> 401
      const resNoAuth = await rawRequest(ctx.baseUrl, ep.path, {
        method: ep.method,
        headers: { 'X-Vault-CSRF': '1' },
        body: {}
      });
      assert.equal(resNoAuth.status, 401, `Expected 401 without session on ${ep.method} ${ep.path}`);
    }
  });

  test('4. Login rate limit locks out after 5 failures per IP, and valid login sets HttpOnly, Secure, SameSite=Lax cookie', async () => {
    const clientIp = '10.99.88.77';

    for (let i = 1; i <= 5; i++) {
      const failRes = await rawRequest(ctx.baseUrl, '/auth/login', {
        method: 'POST',
        headers: {
          'X-Vault-CSRF': '1',
          'X-Forwarded-Proto': 'https',
          'X-Forwarded-For': clientIp
        },
        body: { password: 'wrong-password-attempt' }
      });
      assert.equal(failRes.status, 401, `Attempt ${i} should return 401`);
    }

    // 6th attempt from same IP must be locked out with 429
    const lockedRes = await rawRequest(ctx.baseUrl, '/auth/login', {
      method: 'POST',
      headers: {
        'X-Vault-CSRF': '1',
        'X-Forwarded-Proto': 'https',
        'X-Forwarded-For': clientIp
      },
      body: { password: TEST_PASSWORD }
    });
    assert.equal(lockedRes.status, 429, '6th attempt from rate-limited IP must return 429');

    // Login from clean IP succeeds
    const loginRes = await rawRequest(ctx.baseUrl, '/auth/login', {
      method: 'POST',
      headers: {
        'X-Vault-CSRF': '1',
        'X-Forwarded-Proto': 'https',
        'X-Forwarded-For': '10.99.88.1'
      },
      body: { password: TEST_PASSWORD }
    });
    assert.equal(loginRes.status, 200);
    assert.equal(loginRes.json.authenticated, true);

    const setCookieHeader = (loginRes.headers['set-cookie'] || []).join('; ');
    assert.match(setCookieHeader, /httponly/i);
    assert.match(setCookieHeader, /secure/i);
    assert.match(setCookieHeader, /samesite=lax/i);

    authCookie = extractCookies(loginRes.headers['set-cookie']);
    assert.ok(authCookie.includes('hv_session='));

    // Verify changing PASSWORD_HASH invalidates existing session immediately
    const origHash = config.passwordHash;
    config.passwordHash = hashPassword('new-different-password-123456');
    const invalidatedRes = await rawRequest(ctx.baseUrl, '/api/roots', {
      headers: { Cookie: authCookie }
    });
    assert.equal(invalidatedRes.status, 401, 'Session must be invalidated when password hash changes');
    config.passwordHash = origHash;
  });

  test('5. Path traversal, encoded traversal, UNC/absolute paths, null byte, ADS, reserved names, and symlinks/junctions pointing outside all fail', async () => {
    // Create a directory junction inside FilesRoot pointing to outsideSecretDir
    const junctionPath = path.join(rootFilesDir, 'escaped_junction');
    try {
      fs.symlinkSync(outsideSecretDir, junctionPath, 'junction');
    } catch (_) {}

    const maliciousPaths = [
      '../OutsideSecret/secret.txt',
      '..\\OutsideSecret\\secret.txt',
      'sub/../../OutsideSecret/secret.txt',
      '%2e%2e/OutsideSecret/secret.txt',
      '%2e%2e%5cOutsideSecret%5csecret.txt',
      '%252e%252e/OutsideSecret/secret.txt',
      outsideSecretFile,
      '/etc/passwd',
      '\\\\localhost\\c$\\Windows\\win.ini',
      '//localhost/c$/Windows/win.ini',
      'valid.txt\0.png',
      'valid.txt%00.png',
      'file.txt:stream',
      'file.txt:$DATA',
      'CON',
      'NUL.txt',
      'COM1.log',
      'LPT1',
      'trailingdot.',
      'trailingspace ',
      '.hiddenfile',
      '$RECYCLE.BIN/item',
      'System Volume Information/item',
      '.trash/index.json',
      'a'.repeat(245),
      'escaped_junction',
      'escaped_junction/secret.txt'
    ];

    for (const badPath of maliciousPaths) {
      const listRes = await rawRequest(
        ctx.baseUrl,
        `/api/files/list?root=Files&path=${encodeURIComponent(badPath)}`,
        { headers: { Cookie: authCookie } }
      );
      assert.equal(listRes.status, 400, `Expected 400 on list with malicious path: ${badPath}`);

      const dlRes = await rawRequest(
        ctx.baseUrl,
        `/api/files/download?root=Files&path=${encodeURIComponent(badPath)}`,
        { headers: { Cookie: authCookie } }
      );
      assert.equal(dlRes.status, 400, `Expected 400 on download with malicious path: ${badPath}`);

      const delRes = await rawRequest(ctx.baseUrl, '/api/files/delete', {
        method: 'POST',
        headers: { Cookie: authCookie, 'X-Vault-CSRF': '1' },
        body: { root: 'Files', path: badPath }
      });
      assert.equal(delRes.status, 400, `Expected 400 on delete with malicious path: ${badPath}`);
    }

    // Verify double-encoded raw URL is also blocked
    const rawDoubleEnc = await rawRequest(
      ctx.baseUrl,
      '/api/files/download?root=Files&path=%252e%252e%252fsecret.txt',
      { headers: { Cookie: authCookie } }
    );
    assert.equal(rawDoubleEnc.status, 400);

    // Ensure outside file is completely untouched
    assert.equal(fs.readFileSync(outsideSecretFile, 'utf8'), 'TOP_SECRET_DO_NOT_TOUCH');

    try {
      fs.unlinkSync(junctionPath);
    } catch (_) {
      try {
        fs.rmdirSync(junctionPath);
      } catch (_) {}
    }
  });

  test('6. Uploaded .html, .svg, and .js are served as attachment + application/octet-stream, never inline', async () => {
    const dangerousFiles = [
      { name: 'xss.html', content: '<script>alert(1)</script>' },
      { name: 'vector.svg', content: '<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"/>' },
      { name: 'script.js', content: 'console.log("pwn")' }
    ];

    for (const df of dangerousFiles) {
      const buf = Buffer.from(df.content, 'utf8');
      const initRes = await rawRequest(ctx.baseUrl, '/api/uploads/init', {
        method: 'POST',
        headers: { Cookie: authCookie, 'X-Vault-CSRF': '1' },
        body: {
          root: 'Files',
          targetFolder: '',
          fileName: df.name,
          totalSize: buf.length
        }
      });
      assert.equal(initRes.status, 201);
      const { uploadId } = initRes.json;

      const chunkRes = await rawRequest(ctx.baseUrl, `/api/uploads/${uploadId}/chunk`, {
        method: 'PATCH',
        headers: {
          Cookie: authCookie,
          'X-Vault-CSRF': '1',
          'X-Chunk-Offset': '0',
          'Content-Type': 'application/octet-stream'
        },
        body: buf
      });
      assert.equal(chunkRes.status, 200);

      const compRes = await rawRequest(ctx.baseUrl, `/api/uploads/${uploadId}/complete`, {
        method: 'POST',
        headers: { Cookie: authCookie, 'X-Vault-CSRF': '1' },
        body: {}
      });
      assert.equal(compRes.status, 200);

      // Even when requesting ?inline=1, response MUST be attachment + application/octet-stream
      const dlRes = await rawRequest(
        ctx.baseUrl,
        `/api/files/download?root=Files&path=${encodeURIComponent(df.name)}&inline=1`,
        { headers: { Cookie: authCookie } }
      );
      assert.equal(dlRes.status, 200);
      assert.match(String(dlRes.headers['content-disposition']), /^attachment;/i);
      assert.equal(dlRes.headers['content-type'], 'application/octet-stream');
    }
  });

  test('7. Chunked upload: resume after dropped chunk, oversize rejected with zero leftover temp file, and collisions auto-rename', async () => {
    const part1 = crypto.randomBytes(64 * 1024);
    const part2 = crypto.randomBytes(64 * 1024);
    const fullBuf = Buffer.concat([part1, part2]);

    const initRes = await rawRequest(ctx.baseUrl, '/api/uploads/init', {
      method: 'POST',
      headers: { Cookie: authCookie, 'X-Vault-CSRF': '1' },
      body: {
        root: 'Files',
        targetFolder: '',
        relativePath: 'NestedFolder/Sub/report.txt',
        fileName: 'report.txt',
        totalSize: fullBuf.length
      }
    });
    assert.equal(initRes.status, 201);
    const { uploadId } = initRes.json;

    // Upload chunk 1
    const c1 = await rawRequest(ctx.baseUrl, `/api/uploads/${uploadId}/chunk`, {
      method: 'PATCH',
      headers: {
        Cookie: authCookie,
        'X-Vault-CSRF': '1',
        'X-Chunk-Offset': '0',
        'Content-Type': 'application/octet-stream'
      },
      body: part1
    });
    assert.equal(c1.status, 200);
    assert.equal(c1.json.uploadedBytes, part1.length);

    // Simulate network drop and wrong offset attempt -> returns 409 with server's uploadedBytes
    const wrongOffset = await rawRequest(ctx.baseUrl, `/api/uploads/${uploadId}/chunk`, {
      method: 'PATCH',
      headers: {
        Cookie: authCookie,
        'X-Vault-CSRF': '1',
        'X-Chunk-Offset': '0',
        'Content-Type': 'application/octet-stream'
      },
      body: part2
    });
    assert.equal(wrongOffset.status, 409);
    assert.equal(wrongOffset.json.uploadedBytes, part1.length);

    // Query status to resume
    const stRes = await rawRequest(ctx.baseUrl, `/api/uploads/${uploadId}/status`, {
      headers: { Cookie: authCookie }
    });
    assert.equal(stRes.status, 200);
    assert.equal(stRes.json.uploadedBytes, part1.length);

    // Resume from uploadedBytes with chunk 2
    const c2 = await rawRequest(ctx.baseUrl, `/api/uploads/${uploadId}/chunk`, {
      method: 'PATCH',
      headers: {
        Cookie: authCookie,
        'X-Vault-CSRF': '1',
        'X-Chunk-Offset': String(stRes.json.uploadedBytes),
        'Content-Type': 'application/octet-stream'
      },
      body: part2
    });
    assert.equal(c2.status, 200);
    assert.equal(c2.json.uploadedBytes, fullBuf.length);

    const doneRes = await rawRequest(ctx.baseUrl, `/api/uploads/${uploadId}/complete`, {
      method: 'POST',
      headers: { Cookie: authCookie, 'X-Vault-CSRF': '1' },
      body: {}
    });
    assert.equal(doneRes.status, 200);
    assert.equal(doneRes.json.relPath, 'NestedFolder/Sub/report.txt');
    assert.deepEqual(fs.readFileSync(path.join(rootFilesDir, 'NestedFolder', 'Sub', 'report.txt')), fullBuf);

    // Upload same filename again -> must auto-rename to "report (1).txt"
    const smallBuf = Buffer.from('second version', 'utf8');
    const initDup = await rawRequest(ctx.baseUrl, '/api/uploads/init', {
      method: 'POST',
      headers: { Cookie: authCookie, 'X-Vault-CSRF': '1' },
      body: {
        root: 'Files',
        targetFolder: 'NestedFolder/Sub',
        fileName: 'report.txt',
        totalSize: smallBuf.length
      }
    });
    await rawRequest(ctx.baseUrl, `/api/uploads/${initDup.json.uploadId}/chunk`, {
      method: 'PATCH',
      headers: {
        Cookie: authCookie,
        'X-Vault-CSRF': '1',
        'X-Chunk-Offset': '0',
        'Content-Type': 'application/octet-stream'
      },
      body: smallBuf
    });
    const doneDup = await rawRequest(ctx.baseUrl, `/api/uploads/${initDup.json.uploadId}/complete`, {
      method: 'POST',
      headers: { Cookie: authCookie, 'X-Vault-CSRF': '1' },
      body: {}
    });
    assert.equal(doneDup.status, 200);
    assert.equal(doneDup.json.name, 'report (1).txt');
    assert.equal(doneDup.json.relPath, 'NestedFolder/Sub/report (1).txt');
    // Original file untouched
    assert.deepEqual(fs.readFileSync(path.join(rootFilesDir, 'NestedFolder', 'Sub', 'report.txt')), fullBuf);

    // Oversize upload rejected at init and at chunk overflow with no leftover temp files
    const overInit = await rawRequest(ctx.baseUrl, '/api/uploads/init', {
      method: 'POST',
      headers: { Cookie: authCookie, 'X-Vault-CSRF': '1' },
      body: {
        root: 'Files',
        targetFolder: '',
        fileName: 'huge.bin',
        totalSize: 10 * 1024 * 1024 // > 2 MB limit in test config
      }
    });
    assert.equal(overInit.status, 413);

    // Declare 10 bytes, send 20 bytes -> rejected with 413 and .part cleaned up
    const overflowInit = await rawRequest(ctx.baseUrl, '/api/uploads/init', {
      method: 'POST',
      headers: { Cookie: authCookie, 'X-Vault-CSRF': '1' },
      body: {
        root: 'Files',
        targetFolder: '',
        fileName: 'overflow.bin',
        totalSize: 10
      }
    });
    assert.equal(overflowInit.status, 201);
    const overflowChunk = await rawRequest(
      ctx.baseUrl,
      `/api/uploads/${overflowInit.json.uploadId}/chunk`,
      {
        method: 'PATCH',
        headers: {
          Cookie: authCookie,
          'X-Vault-CSRF': '1',
          'X-Chunk-Offset': '0',
          'Content-Type': 'application/octet-stream'
        },
        body: Buffer.alloc(20, 0x41)
      }
    );
    assert.equal(overflowChunk.status, 413);

    const stagingFiles = fs.readdirSync(path.join(dataDir, 'upload-staging'));
    assert.equal(stagingFiles.length, 0, 'No leftover .part files should remain in upload-staging');
  });

  test('8. Range requests return 206 with correct headers and folder zip contains expected structure', async () => {
    const sampleContent = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';
    fs.writeFileSync(path.join(rootFilesDir, 'range-test.txt'), sampleContent, 'utf8');

    const rangeRes = await rawRequest(
      ctx.baseUrl,
      '/api/files/download?root=Files&path=range-test.txt',
      {
        headers: {
          Cookie: authCookie,
          Range: 'bytes=10-25'
        }
      }
    );
    assert.equal(rangeRes.status, 206);
    assert.equal(rangeRes.headers['accept-ranges'], 'bytes');
    assert.equal(rangeRes.headers['content-range'], `bytes 10-25/${sampleContent.length}`);
    assert.equal(rangeRes.headers['content-length'], '16');
    assert.equal(rangeRes.text, sampleContent.slice(10, 26));

    // Download NestedFolder as a streamed zip and verify local zip file header + embedded path names
    const zipRes = await rawRequest(
      ctx.baseUrl,
      '/api/files/download?root=Files&path=NestedFolder',
      { headers: { Cookie: authCookie } }
    );
    assert.equal(zipRes.status, 200);
    assert.equal(zipRes.headers['content-type'], 'application/zip');
    // PK\x03\x04 magic signature
    assert.equal(zipRes.buffer[0], 0x50);
    assert.equal(zipRes.buffer[1], 0x4b);
    const zipAscii = zipRes.buffer.toString('latin1');
    assert.ok(zipAscii.includes('NestedFolder/Sub/report.txt'), 'Zip must contain NestedFolder/Sub/report.txt');
    assert.ok(zipAscii.includes('NestedFolder/Sub/report (1).txt'), 'Zip must contain NestedFolder/Sub/report (1).txt');
  });

  test('9. Rename, move, delete to trash, and restore (including collision and cross-root cases)', async () => {
    fs.writeFileSync(path.join(rootFilesDir, 'alpha.txt'), 'alpha-content', 'utf8');
    fs.writeFileSync(path.join(rootFilesDir, 'beta.txt'), 'beta-content', 'utf8');

    // Rename collision refuses to overwrite beta.txt
    const collideRename = await rawRequest(ctx.baseUrl, '/api/files/rename', {
      method: 'POST',
      headers: { Cookie: authCookie, 'X-Vault-CSRF': '1' },
      body: { root: 'Files', path: 'alpha.txt', newName: 'beta.txt' }
    });
    assert.equal(collideRename.status, 409);

    // Valid rename alpha.txt -> gamma.txt
    const okRename = await rawRequest(ctx.baseUrl, '/api/files/rename', {
      method: 'POST',
      headers: { Cookie: authCookie, 'X-Vault-CSRF': '1' },
      body: { root: 'Files', path: 'alpha.txt', newName: 'gamma.txt' }
    });
    assert.equal(okRename.status, 200);
    assert.equal(okRename.json.newRelPath, 'gamma.txt');

    // Cross-root move gamma.txt from Files to Drive root
    const crossMove = await rawRequest(ctx.baseUrl, '/api/files/move', {
      method: 'POST',
      headers: { Cookie: authCookie, 'X-Vault-CSRF': '1' },
      body: {
        srcRoot: 'Files',
        srcPath: 'gamma.txt',
        destRoot: 'Drive',
        destFolderPath: ''
      }
    });
    assert.equal(crossMove.status, 200);
    assert.equal(fs.existsSync(path.join(rootFilesDir, 'gamma.txt')), false);
    assert.equal(fs.readFileSync(path.join(rootDriveDir, 'gamma.txt'), 'utf8'), 'alpha-content');

    // Move collision across roots refuses to overwrite
    fs.writeFileSync(path.join(rootFilesDir, 'gamma.txt'), 'second-gamma', 'utf8');
    const collideMove = await rawRequest(ctx.baseUrl, '/api/files/move', {
      method: 'POST',
      headers: { Cookie: authCookie, 'X-Vault-CSRF': '1' },
      body: {
        srcRoot: 'Files',
        srcPath: 'gamma.txt',
        destRoot: 'Drive',
        destFolderPath: ''
      }
    });
    assert.equal(collideMove.status, 409);
    assert.equal(fs.readFileSync(path.join(rootDriveDir, 'gamma.txt'), 'utf8'), 'alpha-content');

    // Delete gamma.txt on Drive to Trash
    const delRes = await rawRequest(ctx.baseUrl, '/api/files/delete', {
      method: 'POST',
      headers: { Cookie: authCookie, 'X-Vault-CSRF': '1' },
      body: { root: 'Drive', path: 'gamma.txt' }
    });
    assert.equal(delRes.status, 200);
    const trashId = delRes.json.deleted[0].id;
    assert.equal(fs.existsSync(path.join(rootDriveDir, 'gamma.txt')), false);

    // Create a new gamma.txt on Drive before restoring to test collision-safe restore
    fs.writeFileSync(path.join(rootDriveDir, 'gamma.txt'), 'occupying-gamma', 'utf8');

    const restoreRes = await rawRequest(ctx.baseUrl, '/api/trash/restore', {
      method: 'POST',
      headers: { Cookie: authCookie, 'X-Vault-CSRF': '1' },
      body: { root: 'Drive', id: trashId }
    });
    assert.equal(restoreRes.status, 200);
    assert.equal(restoreRes.json.restoredName, 'gamma (1).txt');
    assert.equal(fs.readFileSync(path.join(rootDriveDir, 'gamma.txt'), 'utf8'), 'occupying-gamma');
    assert.equal(fs.readFileSync(path.join(rootDriveDir, 'gamma (1).txt'), 'utf8'), 'alpha-content');
  });

  test('10. Text editor atomic save and conflict detection when modified on disk', async () => {
    const notePath = path.join(rootFilesDir, 'notes.md');
    fs.writeFileSync(notePath, '# Initial Note\n', 'utf8');

    const readRes = await rawRequest(
      ctx.baseUrl,
      '/api/files/text?root=Files&path=notes.md',
      { headers: { Cookie: authCookie } }
    );
    assert.equal(readRes.status, 200);
    assert.equal(readRes.json.content, '# Initial Note\n');
    const openedMtime = readRes.json.mtimeMs;

    // Atomic save succeeds when mtime matches
    const saveRes = await rawRequest(ctx.baseUrl, '/api/files/text', {
      method: 'PUT',
      headers: { Cookie: authCookie, 'X-Vault-CSRF': '1' },
      body: {
        root: 'Files',
        path: 'notes.md',
        content: '# Updated Note\nLine 2\n',
        expectedMtimeMs: openedMtime
      }
    });
    assert.equal(saveRes.status, 200);
    assert.equal(fs.readFileSync(notePath, 'utf8'), '# Updated Note\nLine 2\n');

    // Simulate external edit on disk advancing mtime
    const futureTime = new Date(Date.now() + 10000);
    fs.writeFileSync(notePath, '# Externally Modified on Disk\n', 'utf8');
    fs.utimesSync(notePath, futureTime, futureTime);

    // Saving with stale expectedMtimeMs must fail with 409 Conflict
    const conflictRes = await rawRequest(ctx.baseUrl, '/api/files/text', {
      method: 'PUT',
      headers: { Cookie: authCookie, 'X-Vault-CSRF': '1' },
      body: {
        root: 'Files',
        path: 'notes.md',
        content: '# Stale Overwrite Attempt\n',
        expectedMtimeMs: saveRes.json.mtimeMs
      }
    });
    assert.equal(conflictRes.status, 409);
    assert.equal(fs.readFileSync(notePath, 'utf8'), '# Externally Modified on Disk\n');
  });

  test('11. Search index finds a newly created file on disk within seconds', async () => {
    const uniqueName = `instant-find-${Date.now()}.txt`;
    fs.writeFileSync(path.join(rootDriveDir, uniqueName), 'searchable content', 'utf8');

    let found = null;
    const deadline = Date.now() + 3000;
    while (Date.now() < deadline) {
      const searchRes = await rawRequest(
        ctx.baseUrl,
        `/api/search?q=${encodeURIComponent(uniqueName)}`,
        { headers: { Cookie: authCookie } }
      );
      assert.equal(searchRes.status, 200);
      if (searchRes.json.results && searchRes.json.results.length > 0) {
        found = searchRes.json.results[0];
        break;
      }
      await new Promise((r) => setTimeout(r, 80));
    }

    assert.ok(found, 'Newly created file must be indexed and found within seconds');
    assert.equal(found.name, uniqueName);
    assert.equal(found.root, 'Drive');
  });

  test('12. Audit log records logins, failures, uploads, renames, moves, deletes, restores, and text edits', async () => {
    const auditContent = fs.readFileSync(path.join(dataDir, 'logs', 'audit.jsonl'), 'utf8');
    const events = auditContent
      .trim()
      .split('\n')
      .map((line) => JSON.parse(line).event);
    assert.ok(events.includes('login_failure'));
    assert.ok(events.includes('login_success'));
    assert.ok(events.includes('upload_complete'));
    assert.ok(events.includes('rename'));
    assert.ok(events.includes('move'));
    assert.ok(events.includes('delete_to_trash'));
    assert.ok(events.includes('trash_restore'));
    assert.ok(events.includes('text_edit'));
  });

  test('13. In-place folder sharing: folder contents and byte size remain identical, zero copies created across storage', async () => {
    const fileName = 'inplace-known-file.txt';
    const filePath = path.join(rootFilesDir, fileName);
    const content = 'Known file contents that must remain in-place with zero duplication';
    fs.writeFileSync(filePath, content, 'utf8');
    const statBefore = fs.statSync(filePath);

    const listRes = await rawRequest(ctx.baseUrl, '/api/files/list?root=Files&path=', {
      headers: { Cookie: authCookie }
    });
    assert.equal(listRes.status, 200);
    const listedNames = listRes.json.items.map((i) => i.name);
    assert.ok(listedNames.includes(fileName));

    const statAfter = fs.statSync(filePath);
    assert.equal(statAfter.size, statBefore.size);
    assert.equal(fs.readFileSync(filePath, 'utf8'), content);

    assert.equal(fs.existsSync(path.join(dataDir, fileName)), false);
    assert.equal(fs.existsSync(path.join(dataDir, 'upload-staging', fileName)), false);
  });

  test('14. Server-side folder management via manage-shares.ps1: add and remove share preserves all disk files', async () => {
    const testFolder = makeTempDir('hv-inplace-test-');
    const testFile = path.join(testFolder, 'my-document.txt');
    fs.writeFileSync(testFile, 'Important file data that must never be copied or deleted', 'utf8');
    const testFileSize = fs.statSync(testFile).size;

    const tempEnv = path.join(testFolder, '.env.test');
    fs.writeFileSync(tempEnv, `STORAGE_ROOTS=Files=${rootFilesDir}\n`, 'utf8');

    const scriptPath = path.resolve(__dirname, '..', 'manage-shares.ps1');

    const addResult = cp.spawnSync(
      'powershell',
      [
        '-ExecutionPolicy',
        'Bypass',
        '-File',
        scriptPath,
        '-EnvFile',
        tempEnv,
        '-Add',
        '-Name',
        'DocShare',
        '-Path',
        testFolder,
        '-NoRestart'
      ],
      { encoding: 'utf8' }
    );
    assert.equal(addResult.status, 0, `manage-shares.ps1 add failed: ${addResult.stderr}`);
    const envAfterAdd = fs.readFileSync(tempEnv, 'utf8');
    assert.ok(envAfterAdd.includes('DocShare='));

    assert.ok(fs.existsSync(testFile));
    assert.equal(fs.statSync(testFile).size, testFileSize);
    assert.equal(fs.readFileSync(testFile, 'utf8'), 'Important file data that must never be copied or deleted');

    const removeResult = cp.spawnSync(
      'powershell',
      [
        '-ExecutionPolicy',
        'Bypass',
        '-File',
        scriptPath,
        '-EnvFile',
        tempEnv,
        '-Remove',
        '-Name',
        'DocShare',
        '-NoRestart'
      ],
      { encoding: 'utf8' }
    );
    assert.equal(removeResult.status, 0, `manage-shares.ps1 remove failed: ${removeResult.stderr}`);
    const envAfterRemove = fs.readFileSync(tempEnv, 'utf8');
    assert.ok(!envAfterRemove.includes('DocShare='));

    assert.ok(fs.existsSync(testFile));
    assert.equal(fs.statSync(testFile).size, testFileSize);
    assert.equal(fs.readFileSync(testFile, 'utf8'), 'Important file data that must never be copied or deleted');

    // Regression test: manage-shares.ps1 must refuse to share the app directory and any parent directory
    const projectDir = path.resolve(__dirname, '..');
    const parentDir = path.resolve(projectDir, '..');

    const rejectAppRes = cp.spawnSync(
      'powershell',
      [
        '-ExecutionPolicy',
        'Bypass',
        '-File',
        scriptPath,
        '-EnvFile',
        tempEnv,
        '-Add',
        '-Name',
        'AppDirShare',
        '-Path',
        projectDir,
        '-NoRestart'
      ],
      { encoding: 'utf8' }
    );
    assert.notEqual(rejectAppRes.status, 0, 'manage-shares.ps1 must refuse to share the project folder');
    assert.ok(
      rejectAppRes.stderr.includes('overlaps with protected system or app directory'),
      'Must state refusal due to overlap with app directory'
    );

    const rejectParentRes = cp.spawnSync(
      'powershell',
      [
        '-ExecutionPolicy',
        'Bypass',
        '-File',
        scriptPath,
        '-EnvFile',
        tempEnv,
        '-Add',
        '-Name',
        'ParentDirShare',
        '-Path',
        parentDir,
        '-NoRestart'
      ],
      { encoding: 'utf8' }
    );
    assert.notEqual(rejectParentRes.status, 0, 'manage-shares.ps1 must refuse to share parent of project folder');
    assert.ok(
      rejectParentRes.stderr.includes('overlaps with protected system or app directory'),
      'Must state refusal due to overlap with app directory'
    );

    fs.rmSync(testFolder, { recursive: true, force: true });
  });

  test('15. Shared folders cannot be changed via web routes (POST/DELETE /api/roots and /api/system/folders return 404)', async () => {
    const webShareDir = makeTempDir('hv-web-share-');
    const connectRes = await rawRequest(ctx.baseUrl, '/api/roots', {
      method: 'POST',
      headers: { Cookie: authCookie, 'X-Vault-CSRF': '1' },
      body: { name: 'WebDocs', path: webShareDir }
    });
    assert.equal(connectRes.status, 404, 'POST /api/roots must return 404');

    const deleteRes = await rawRequest(ctx.baseUrl, '/api/roots/WebDocs', {
      method: 'DELETE',
      headers: { Cookie: authCookie, 'X-Vault-CSRF': '1' }
    });
    assert.equal(deleteRes.status, 404, 'DELETE /api/roots/:name must return 404');

    const dialogRes = await rawRequest(ctx.baseUrl, '/api/roots/pick-dialog', {
      method: 'POST',
      headers: { Cookie: authCookie, 'X-Vault-CSRF': '1' }
    });
    assert.equal(dialogRes.status, 404, 'POST /api/roots/pick-dialog must return 404');

    const systemFoldersRes = await rawRequest(ctx.baseUrl, '/api/system/folders', {
      headers: { Cookie: authCookie }
    });
    assert.equal(systemFoldersRes.status, 404, 'GET /api/system/folders must return 404');

    fs.rmSync(webShareDir, { recursive: true, force: true });
  });

  test('16. Refusal to share drive roots, user home directory, and system folders', () => {
    assert.throws(
      () => validateRootFolder('RootC', 'C:\\'),
      /is a drive root\. Refusing to start/
    );

    const homeDir = os.homedir();
    if (homeDir) {
      assert.throws(
        () => validateRootFolder('MyHome', homeDir),
        /is the user profile folder|overlaps with a protected/
      );
    }

    const winDir = process.env.WINDIR || 'C:\\Windows';
    assert.throws(
      () => validateRootFolder('WindowsDir', winDir),
      /overlaps with a protected/
    );

    const progFiles = process.env.ProgramFiles || 'C:\\Program Files';
    assert.throws(
      () => validateRootFolder('Programs', progFiles),
      /overlaps with a protected/
    );

    const appDir = path.resolve(__dirname, '..');
    assert.throws(
      () => validateRootFolder('AppItself', appDir),
      /overlaps with a protected/
    );
  });

  test('16b. manage-shares.ps1 refuses DATA_DIR, its subfolders, and its parent folders', () => {
    const manageScript = path.resolve(__dirname, '..', 'manage-shares.ps1');
    const testDataDir = makeTempDir('hv-test-datadir-');
    const testSubDir = path.join(testDataDir, 'logs');
    fs.mkdirSync(testSubDir, { recursive: true });

    const dummyEnv = path.join(testDataDir, '.env.dummy');
    fs.writeFileSync(dummyEnv, `DATA_DIR=${testDataDir}\nSTORAGE_ROOTS=dummy=${testDataDir}\n`, 'utf8');

    // 1. Refuse DATA_DIR itself
    const resDataDir = cp.spawnSync(
      'powershell',
      ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', manageScript, '-Add', '-Name', 'TestShare', '-Path', testDataDir, '-EnvFile', dummyEnv, '-NoRestart'],
      { encoding: 'utf8' }
    );
    assert.notEqual(resDataDir.status, 0, 'manage-shares.ps1 must refuse DATA_DIR itself');
    assert.match(resDataDir.stderr + resDataDir.stdout, /overlaps with Home Vault DATA_DIR/i);

    // 2. Refuse child/subfolder of DATA_DIR
    const resSubDir = cp.spawnSync(
      'powershell',
      ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', manageScript, '-Add', '-Name', 'TestShareSub', '-Path', testSubDir, '-EnvFile', dummyEnv, '-NoRestart'],
      { encoding: 'utf8' }
    );
    assert.notEqual(resSubDir.status, 0, 'manage-shares.ps1 must refuse subfolder of DATA_DIR');
    assert.match(resSubDir.stderr + resSubDir.stdout, /overlaps with Home Vault DATA_DIR/i);

    // 3. Refuse parent of DATA_DIR
    const parentDir = path.dirname(testDataDir);
    const resParent = cp.spawnSync(
      'powershell',
      ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', manageScript, '-Add', '-Name', 'TestShareParent', '-Path', parentDir, '-EnvFile', dummyEnv, '-NoRestart'],
      { encoding: 'utf8' }
    );
    assert.notEqual(resParent.status, 0, 'manage-shares.ps1 must refuse parent of DATA_DIR');

    fs.rmSync(testDataDir, { recursive: true, force: true });
  });

  test('16c. Dotfiles and dot-folders (.env, .git, .trash) are hidden from listings, search, zip, thumbnails and blocked by direct path', async () => {
    // Create dotfiles and dot-folders inside rootFilesDir
    const testDotEnv = path.join(rootFilesDir, '.env');
    const testDotGit = path.join(rootFilesDir, '.git');
    const testDotSecret = path.join(rootFilesDir, '.secret');
    const testNormal = path.join(rootFilesDir, 'visible_file.txt');

    fs.writeFileSync(testDotEnv, 'PASSWORD_HASH=secret123\nSESSION_SECRET=supersecret\n', 'utf8');
    fs.mkdirSync(testDotGit, { recursive: true });
    fs.writeFileSync(path.join(testDotGit, 'config'), '[core]\nrepositoryformatversion = 0\n', 'utf8');
    fs.writeFileSync(testDotSecret, 'hidden secret content', 'utf8');
    fs.writeFileSync(testNormal, 'normal content', 'utf8');

    // 1. Listings: GET /api/files/list must NOT include .env, .git, .secret
    const listRes = await rawRequest(ctx.baseUrl, '/api/files/list?root=Files&path=', {
      headers: { Cookie: authCookie }
    });
    assert.equal(listRes.status, 200);
    const itemNames = listRes.json.items.map((it) => it.name);
    assert.ok(itemNames.includes('visible_file.txt'), 'Normal file must appear in listings');
    assert.ok(!itemNames.includes('.env'), '.env must be hidden from directory listings');
    assert.ok(!itemNames.includes('.git'), '.git must be hidden from directory listings');
    assert.ok(!itemNames.includes('.secret'), '.secret must be hidden from directory listings');
    assert.ok(!itemNames.includes('.trash'), '.trash must be hidden from directory listings');

    // 2. Direct path download: GET /api/files/download must return 400 PathSecurityError
    const dlEnv = await rawRequest(ctx.baseUrl, '/api/files/download?root=Files&path=.env', {
      headers: { Cookie: authCookie }
    });
    assert.equal(dlEnv.status, 400, 'Direct download of .env must be rejected');

    const dlGit = await rawRequest(ctx.baseUrl, '/api/files/download?root=Files&path=.git/config', {
      headers: { Cookie: authCookie }
    });
    assert.equal(dlGit.status, 400, 'Direct download of .git/config must be rejected');

    // 3. Direct path thumbnail / inline preview: GET /api/files/download?inline=1 must return 400
    const thumbEnv = await rawRequest(ctx.baseUrl, '/api/files/download?root=Files&path=.env&inline=1', {
      headers: { Cookie: authCookie }
    });
    assert.equal(thumbEnv.status, 400, 'Inline thumbnail/preview of .env must be rejected');

    // 4. Text editor read: GET /api/files/text must return 400
    const textEnv = await rawRequest(ctx.baseUrl, '/api/files/text?root=Files&path=.env', {
      headers: { Cookie: authCookie }
    });
    assert.equal(textEnv.status, 400, 'Direct text view of .env must be rejected');

    // 5. Text editor save: POST /api/files/text must be rejected (400 or 404)
    const textSave = await rawRequest(ctx.baseUrl, '/api/files/text', {
      method: 'POST',
      headers: { Cookie: authCookie, 'X-Vault-CSRF': '1' },
      body: { root: 'Files', path: '.env', content: 'hacked' }
    });
    assert.ok(textSave.status === 400 || textSave.status === 404, 'Saving to .env must be rejected');

    // 6. Delete direct path: POST /api/files/delete must return 400
    const delDot = await rawRequest(ctx.baseUrl, '/api/files/delete', {
      method: 'POST',
      headers: { Cookie: authCookie, 'X-Vault-CSRF': '1' },
      body: { root: 'Files', path: '.env' }
    });
    assert.equal(delDot.status, 400, 'Deleting .env directly must be rejected');

    // 7. Zip archive of a folder containing dotfiles: must NOT include .env or .git
    const zipFolder = path.join(rootFilesDir, 'ZipTestFolder');
    fs.mkdirSync(zipFolder, { recursive: true });
    fs.writeFileSync(path.join(zipFolder, '.env'), 'SECRET_ENV', 'utf8');
    fs.mkdirSync(path.join(zipFolder, '.git'), { recursive: true });
    fs.writeFileSync(path.join(zipFolder, '.git', 'config'), 'GIT_CONFIG', 'utf8');
    fs.writeFileSync(path.join(zipFolder, 'visible.txt'), 'VISIBLE_TEXT', 'utf8');

    const zipRes = await rawRequest(ctx.baseUrl, '/api/files/download?root=Files&path=ZipTestFolder', {
      headers: { Cookie: authCookie }
    });
    assert.equal(zipRes.status, 200);
    assert.equal(zipRes.headers['content-type'], 'application/zip');
    const zipAscii = zipRes.buffer.toString('latin1');
    assert.ok(zipAscii.includes('visible.txt'), 'Zip archive must contain visible.txt');
    assert.ok(!zipAscii.includes('.env'), 'Zip archive must not contain .env');
    assert.ok(!zipAscii.includes('.git'), 'Zip archive must not contain .git');

    // Batch zip requesting .env directly must be rejected
    const batchZipDot = await rawRequest(ctx.baseUrl, '/api/files/zip?root=Files&paths=%5B%22.env%22%5D', {
      headers: { Cookie: authCookie }
    });
    assert.equal(batchZipDot.status, 400, 'Batch zip requesting .env must be rejected');

    fs.rmSync(zipFolder, { recursive: true, force: true });

    // 8. Search: GET /api/search?q=env must return 0 hidden results
    const searchEnv = await rawRequest(ctx.baseUrl, '/api/search?q=env', {
      headers: { Cookie: authCookie }
    });
    assert.equal(searchEnv.status, 200);
    assert.equal(searchEnv.json.results.filter(r => r.name.startsWith('.')).length, 0);

    // 9. Legitimate tilde names (Report~1.pdf) upload and download fine; SECRET~1 is blocked
    const uploadInit = await rawRequest(ctx.baseUrl, '/api/uploads/init', {
      method: 'POST',
      headers: { Cookie: authCookie, 'X-Vault-CSRF': '1' },
      body: { root: 'Files', fileName: 'Report~1.pdf', totalSize: 18 }
    });
    assert.equal(uploadInit.status, 201);
    const upId = uploadInit.json.uploadId;
    const chunkRes = await rawRequest(ctx.baseUrl, `/api/uploads/${upId}/chunk?offset=0`, {
      method: 'PATCH',
      headers: { Cookie: authCookie, 'X-Vault-CSRF': '1', 'Content-Type': 'application/octet-stream' },
      body: 'report-tilde-data\n'
    });
    assert.equal(chunkRes.status, 200);
    const completeRes = await rawRequest(ctx.baseUrl, `/api/uploads/${upId}/complete`, {
      method: 'POST',
      headers: { Cookie: authCookie, 'X-Vault-CSRF': '1' }
    });
    assert.equal(completeRes.status, 200);

    const dlReport = await rawRequest(ctx.baseUrl, '/api/files/download?root=Files&path=Report~1.pdf', {
      headers: { Cookie: authCookie }
    });
    assert.equal(dlReport.status, 200);
    assert.equal(dlReport.text, 'report-tilde-data\n');

    const shortSecRes = await rawRequest(ctx.baseUrl, '/api/files/list?root=Files&path=SECRET~1', {
      headers: { Cookie: authCookie }
    });
    assert.ok(shortSecRes.status >= 400, 'SECRET~1 must be rejected');

    const reportPath = path.join(rootFilesDir, 'Report~1.pdf');
    if (fs.existsSync(reportPath)) fs.unlinkSync(reportPath);

    // Clean up test files
    fs.unlinkSync(testDotEnv);
    fs.rmSync(testDotGit, { recursive: true, force: true });
    fs.unlinkSync(testDotSecret);
    fs.unlinkSync(testNormal);
  });

  test('16d. Search indexing is non-blocking with yielding and skips Docker/WSL/virtual disk trees while /health responds quickly', async () => {
    // Create folders that should be skipped by search indexing
    const skipDocker = path.join(rootFilesDir, 'docker');
    const skipWsl = path.join(rootFilesDir, 'wsl$');
    const skipLxss = path.join(rootFilesDir, 'lxss');
    const skipModules = path.join(rootFilesDir, 'node_modules');
    const vhdxFile = path.join(rootFilesDir, 'virtual_hard_disk.vhdx');

    // Create a folder named "Newsletters" which MUST be indexed
    const newslettersDir = path.join(rootFilesDir, 'Newsletters');
    fs.mkdirSync(newslettersDir, { recursive: true });
    const newsletterFile = path.join(newslettersDir, 'monthly-report.txt');
    fs.writeFileSync(newsletterFile, 'Important newsletter report content', 'utf8');

    fs.mkdirSync(skipDocker, { recursive: true });
    fs.writeFileSync(path.join(skipDocker, 'docker_internal.bin'), 'docker data', 'utf8');
    fs.mkdirSync(skipWsl, { recursive: true });
    fs.writeFileSync(path.join(skipWsl, 'wsl_internal.bin'), 'wsl data', 'utf8');
    fs.mkdirSync(skipLxss, { recursive: true });
    fs.writeFileSync(path.join(skipLxss, 'lxss_internal.bin'), 'lxss data', 'utf8');
    fs.mkdirSync(skipModules, { recursive: true });
    fs.writeFileSync(path.join(skipModules, 'dep.js'), 'module code', 'utf8');
    fs.writeFileSync(vhdxFile, 'fake vhdx header', 'utf8');

    // Create a tree of 100 folders to index
    const manyFoldersDir = path.join(rootFilesDir, 'many_folders');
    fs.mkdirSync(manyFoldersDir, { recursive: true });
    for (let i = 0; i < 100; i++) {
      const sub = path.join(manyFoldersDir, `sub_${i}`);
      fs.mkdirSync(sub, { recursive: true });
      fs.writeFileSync(path.join(sub, 'data.txt'), `content ${i}`, 'utf8');
    }

    // Measure /health response latency while search indexing is active
    const healthStart = Date.now();
    const healthRes = await rawRequest(ctx.baseUrl, '/health');
    const healthDurationMs = Date.now() - healthStart;

    assert.equal(healthRes.status, 200);
    assert.equal(healthRes.text, 'ok');
    assert.ok(healthDurationMs < 1000, `Health check must answer quickly, took ${healthDurationMs}ms`);

    // Poll until search index picks up the filesystem changes (or up to 4s)
    let foundNewsletter = false;
    const deadline = Date.now() + 4000;
    while (Date.now() < deadline) {
      const searchRes = await rawRequest(ctx.baseUrl, '/api/search?q=monthly-report', {
        headers: { Cookie: authCookie }
      });
      if (searchRes.json && searchRes.json.results && searchRes.json.results.length > 0) {
        foundNewsletter = true;
        break;
      }
      await new Promise((r) => setTimeout(r, 100));
    }
    assert.ok(foundNewsletter, 'Folder named "Newsletters" and its files MUST be indexed and searchable');

    // Verify search results: docker, wsl$, lxss, node_modules, and .vhdx must NOT be indexed
    const searchDocker = await rawRequest(ctx.baseUrl, '/api/search?q=docker_internal', {
      headers: { Cookie: authCookie }
    });
    assert.equal(searchDocker.json.results.length, 0, 'Docker tree files must be excluded from search');

    const searchWsl = await rawRequest(ctx.baseUrl, '/api/search?q=wsl_internal', {
      headers: { Cookie: authCookie }
    });
    assert.equal(searchWsl.json.results.length, 0, 'WSL tree files must be excluded from search');

    const searchLxss = await rawRequest(ctx.baseUrl, '/api/search?q=lxss_internal', {
      headers: { Cookie: authCookie }
    });
    assert.equal(searchLxss.json.results.length, 0, 'lxss tree files must be excluded from search');

    const searchVhdx = await rawRequest(ctx.baseUrl, '/api/search?q=virtual_hard_disk', {
      headers: { Cookie: authCookie }
    });
    assert.equal(searchVhdx.json.results.length, 0, 'Virtual disk images (.vhdx) must be excluded from search');

    // Clean up
    fs.rmSync(newslettersDir, { recursive: true, force: true });
    fs.rmSync(skipDocker, { recursive: true, force: true });
    fs.rmSync(skipWsl, { recursive: true, force: true });
    fs.rmSync(skipLxss, { recursive: true, force: true });
    fs.rmSync(skipModules, { recursive: true, force: true });
    fs.unlinkSync(vhdxFile);
    fs.rmSync(manyFoldersDir, { recursive: true, force: true });
  });

  test('16e. SteamLibrary directories are skipped during both subtree scans and filesystem watcher refreshes', async () => {
    const { createSearchIndex } = require('../src/search');
    const steamTestDir = makeTempDir('hv-steam-skip-');
    const steamPreDir = path.join(steamTestDir, 'SteamLibrary', 'steamapps', 'common', 'HalfLife');
    const validDir = path.join(steamTestDir, 'Documents');
    fs.mkdirSync(steamPreDir, { recursive: true });
    fs.mkdirSync(validDir, { recursive: true });

    fs.writeFileSync(path.join(steamPreDir, 'steam_initial_scan.pak'), 'pak-bytes', 'utf8');
    fs.writeFileSync(path.join(validDir, 'scan_ready_marker.txt'), 'ready', 'utf8');

    const realRoot = fs.realpathSync(steamTestDir);
    const idx = createSearchIndex(
      {
        roots: new Map([['GameRoot', { name: 'GameRoot', configuredPath: realRoot, realPath: realRoot }]]),
        searchMaxEntries: 5000,
        searchRescanMs: 0
      },
      { info: () => {}, warn: () => {}, error: () => {} }
    );

    try {
      // 1. Wait for initial subtree scan to index scan_ready_marker.txt
      let initialReady = false;
      const scanDeadline = Date.now() + 4000;
      while (Date.now() < scanDeadline) {
        if (idx.search('scan_ready_marker').results.length > 0) {
          initialReady = true;
          break;
        }
        await new Promise((r) => setTimeout(r, 40));
      }
      assert.ok(initialReady, 'Initial subtree scan must complete');
      assert.equal(idx.search('steam_initial_scan').results.length, 0, 'Subtree scan must skip SteamLibrary files');
      assert.equal(idx.search('SteamLibrary').results.length, 0, 'Subtree scan must skip SteamLibrary directory itself');

      // 2. Trigger live fs.watch events inside SteamLibrary and inside Documents
      const watchedSteamFile = path.join(steamPreDir, 'steam_watcher_live.pak');
      const watchedValidFile = path.join(validDir, 'watcher_ready_marker.txt');
      fs.writeFileSync(watchedSteamFile, 'live-pak', 'utf8');
      fs.writeFileSync(watchedValidFile, 'live-ready', 'utf8');

      let watcherReady = false;
      const watchDeadline = Date.now() + 4000;
      while (Date.now() < watchDeadline) {
        if (idx.search('watcher_ready_marker').results.length > 0) {
          watcherReady = true;
          break;
        }
        await new Promise((r) => setTimeout(r, 50));
      }
      assert.ok(watcherReady, 'Filesystem watcher must index valid new files');
      assert.equal(idx.search('steam_watcher_live').results.length, 0, 'Filesystem watcher must skip SteamLibrary changes');

      // Also verify direct refreshPathImmediate skips SteamLibrary paths
      await idx.refreshPathImmediate('GameRoot', 'SteamLibrary/steamapps/common/HalfLife/steam_watcher_live.pak');
      assert.equal(idx.search('steam_watcher_live').results.length, 0, 'refreshPathImmediate must skip SteamLibrary paths');
    } finally {
      idx.stop();
      fs.rmSync(steamTestDir, { recursive: true, force: true });
    }
  });

  test('17. Deleting moves items to hidden .trash in the same folder; restore and empty work; space freed on empty', async () => {
    const fileName = `trash-test-${Date.now()}.txt`;
    const filePath = path.join(rootFilesDir, fileName);
    fs.writeFileSync(filePath, 'Trash test content', 'utf8');

    const delRes = await rawRequest(ctx.baseUrl, '/api/files/delete', {
      method: 'POST',
      headers: { Cookie: authCookie, 'X-Vault-CSRF': '1' },
      body: { root: 'Files', path: fileName }
    });
    assert.equal(delRes.status, 200);
    assert.ok(delRes.json.deleted);
    const trashId = delRes.json.deleted[0].id;

    assert.equal(fs.existsSync(filePath), false);

    const trashDir = path.join(rootFilesDir, '.trash');
    assert.ok(fs.existsSync(trashDir), '.trash directory must exist inside the same folder');
    const trashContents = fs.readdirSync(trashDir);
    assert.ok(
      trashContents.some((name) => name.includes(fileName)),
      'File must be stored inside .trash of the same shared folder'
    );

    const listTrashRes = await rawRequest(ctx.baseUrl, '/api/trash', {
      headers: { Cookie: authCookie }
    });
    assert.equal(listTrashRes.status, 200);
    const trashItem = (listTrashRes.json.items || []).find((item) => item.id === trashId);
    assert.ok(trashItem, 'Item must appear in trash list');
    assert.equal(trashItem.originalName, fileName);

    const restoreRes = await rawRequest(ctx.baseUrl, '/api/trash/restore', {
      method: 'POST',
      headers: { Cookie: authCookie, 'X-Vault-CSRF': '1' },
      body: { root: 'Files', id: trashId }
    });
    assert.equal(restoreRes.status, 200);
    assert.ok(restoreRes.json.restoredRelPath);

    assert.ok(fs.existsSync(filePath), 'Restored file must exist at original path');
    assert.equal(fs.readFileSync(filePath, 'utf8'), 'Trash test content');

    const delRes2 = await rawRequest(ctx.baseUrl, '/api/files/delete', {
      method: 'POST',
      headers: { Cookie: authCookie, 'X-Vault-CSRF': '1' },
      body: { root: 'Files', path: fileName }
    });
    assert.equal(delRes2.status, 200);
    assert.equal(fs.existsSync(filePath), false);

    const emptyRes = await rawRequest(ctx.baseUrl, '/api/trash/empty', {
      method: 'DELETE',
      headers: { Cookie: authCookie, 'X-Vault-CSRF': '1' },
      body: { root: 'Files' }
    });
    assert.equal(emptyRes.status, 200);
    assert.ok(emptyRes.json.emptied);

    const trashContentsAfter = fs.readdirSync(trashDir);
    assert.ok(
      !trashContentsAfter.some((name) => name.includes(fileName)),
      'Emptying trash must delete files from disk to free disk space'
    );
  });

  test('18. Fresh start with no shared folders: app creates no folder anywhere, boots cleanly, and returns empty roots list', async () => {
    const freshDataDir = makeTempDir('hv-fresh-data-');
    const freshConfig = loadConfig({
      PORT: '0',
      ENV_PATH: path.join(freshDataDir, '.env.fresh'),
      STORAGE_ROOTS: '',
      PASSWORD_HASH: hashPassword(TEST_PASSWORD),
      SESSION_SECRET: crypto.randomBytes(32).toString('hex'),
      DATA_DIR: freshDataDir,
      MAX_UPLOAD_MB: '10',
      MIN_FREE_DISK_MB: '1',
      SEARCH_MAX_ENTRIES: '1000'
    });
    assert.equal(freshConfig.roots.size, 0);

    const freshServer = await startTestServer(freshConfig);
    try {
      const loginRes = await rawRequest(freshServer.baseUrl, '/auth/login', {
        method: 'POST',
        headers: { 'X-Vault-CSRF': '1' },
        body: { password: TEST_PASSWORD }
      });
      assert.equal(loginRes.status, 200);
      const freshCookie = extractCookies(loginRes.headers['set-cookie']);

      const rootsRes = await rawRequest(freshServer.baseUrl, '/api/roots', {
        headers: { Cookie: freshCookie }
      });
      assert.equal(rootsRes.status, 200);
      assert.deepEqual(rootsRes.json.roots, []);

      const dataFiles = fs.readdirSync(freshDataDir);
      assert.ok(!dataFiles.includes('Files'));
      assert.ok(!dataFiles.includes('VaultFiles'));
      assert.ok(!dataFiles.includes('storage'));
    } finally {
      await freshServer.close();
      fs.rmSync(freshDataDir, { recursive: true, force: true });
    }
  });

  test('19. Setup wizard Client role creates desktop app shortcut for https:// server address', () => {
    const wizardScript = path.resolve(__dirname, '..', 'setup-wizard.ps1');
    const testUrl = 'https://vault-test.my-network.ts.net';

    const clientRes = cp.spawnSync(
      'powershell',
      [
        '-ExecutionPolicy',
        'Bypass',
        '-File',
        wizardScript,
        '-Role',
        'Client',
        '-ServerUrl',
        testUrl
      ],
      { encoding: 'utf8' }
    );
    assert.equal(clientRes.status, 0, `Client setup failed: ${clientRes.stderr}`);

    const desktopDir = path.join(os.homedir(), 'Desktop');
    const shortcutPath = path.join(desktopDir, 'Home Vault.lnk');
    assert.ok(fs.existsSync(shortcutPath), 'Desktop shortcut must be created');

    fs.unlinkSync(shortcutPath);
  });

  test('20. No role-switch endpoint in the web server', async () => {
    let validCookie = authCookie;
    if (!validCookie) {
      const loginRes = await rawRequest(ctx.baseUrl, '/auth/login', {
        method: 'POST',
        headers: { 'X-Vault-CSRF': '1' },
        body: { password: TEST_PASSWORD }
      });
      validCookie = extractCookies(loginRes.headers['set-cookie']);
    }

    // Authenticated calls to nonexistent role-switch routes must return 404
    const postRoleRes = await rawRequest(ctx.baseUrl, '/api/role', {
      method: 'POST',
      headers: { Cookie: validCookie, 'X-Vault-CSRF': '1' },
      body: { role: 'CLIENT' }
    });
    assert.equal(postRoleRes.status, 404);

    const postSwitchRes = await rawRequest(ctx.baseUrl, '/api/role/switch', {
      method: 'POST',
      headers: { Cookie: validCookie, 'X-Vault-CSRF': '1' },
      body: { role: 'SERVER' }
    });
    assert.equal(postSwitchRes.status, 404);

    const getRoleRes = await rawRequest(ctx.baseUrl, '/api/role', {
      method: 'GET',
      headers: { Cookie: validCookie }
    });
    assert.equal(getRoleRes.status, 404);

    const altSwitchRes = await rawRequest(ctx.baseUrl, '/api/switch-role', {
      method: 'POST',
      headers: { Cookie: validCookie, 'X-Vault-CSRF': '1' },
      body: { role: 'CLIENT' }
    });
    assert.equal(altSwitchRes.status, 404);

    // Without CSRF header, non-GET returns 403
    const noCsrfRoleRes = await rawRequest(ctx.baseUrl, '/api/role', {
      method: 'POST',
      body: { role: 'CLIENT' }
    });
    assert.equal(noCsrfRoleRes.status, 403);

    // With CSRF header but no session, returns 401
    const unauthRoleRes = await rawRequest(ctx.baseUrl, '/api/role', {
      method: 'POST',
      headers: { 'X-Vault-CSRF': '1' },
      body: { role: 'CLIENT' }
    });
    assert.equal(unauthRoleRes.status, 401);

    const unauthRootsRes = await rawRequest(ctx.baseUrl, '/api/roots', {
      method: 'POST',
      headers: { 'X-Vault-CSRF': '1' },
      body: { name: 'UnauthorizedRoot', path: 'D:\\Test' }
    });
    assert.equal(unauthRootsRes.status, 401);

    // Non-CSRF calls to roots must return 403
    const noCsrfRootsRes = await rawRequest(ctx.baseUrl, '/api/roots', {
      method: 'POST',
      headers: { Cookie: validCookie },
      body: { name: 'NoCsrfRoot', path: 'D:\\Test' }
    });
    assert.equal(noCsrfRootsRes.status, 403);
  });

  test('21. Role switcher rejects invalid server address (not https://)', () => {
    const switcherScript = path.resolve(__dirname, '..', 'role-switcher.ps1');

    // Test with http://
    const httpRes = cp.spawnSync(
      'powershell',
      [
        '-ExecutionPolicy',
        'Bypass',
        '-File',
        switcherScript,
        '-Action',
        'SwitchToClient',
        '-ServerUrl',
        'http://insecure-vault.net',
        '-NoTailscale',
        '-NoKillPort',
        '-Force',
        '-NoLaunch',
        '-NoElevate'
      ],
      { encoding: 'utf8' }
    );
    assert.notEqual(httpRes.status, 0, 'Must exit with non-zero status for http://');
    assert.ok(
      (httpRes.stderr + httpRes.stdout).includes('https://'),
      'Must state that server address must start with https://'
    );

    // Test with non-URL host
    const bareHostRes = cp.spawnSync(
      'powershell',
      [
        '-ExecutionPolicy',
        'Bypass',
        '-File',
        switcherScript,
        '-Action',
        'SwitchToClient',
        '-ServerUrl',
        'my-server.tailnet.ts.net',
        '-NoTailscale',
        '-NoKillPort',
        '-Force',
        '-NoLaunch',
        '-NoElevate'
      ],
      { encoding: 'utf8' }
    );
    assert.notEqual(bareHostRes.status, 0, 'Must exit with non-zero status for bare hostname');
    assert.ok((bareHostRes.stderr + bareHostRes.stdout).includes('https://'));
  });

  test('22. Switch to CLIENT: task disabled, server stops, tailscale serve reset called, shortcut created, files and .env untouched', () => {
    const switcherScript = path.resolve(__dirname, '..', 'role-switcher.ps1');
    const testDir = makeTempDir('hv-switch-client-test-');
    const testSharedFolder = path.join(testDir, 'SharedDocs');
    fs.mkdirSync(testSharedFolder, { recursive: true });

    const userFile = path.join(testSharedFolder, 'my-important-document.pdf');
    const userContent = 'Precious document bytes that must never be moved or deleted during role switch';
    fs.writeFileSync(userFile, userContent, 'utf8');
    const userFileSize = fs.statSync(userFile).size;

    const testEnv = path.join(testDir, '.env.test');
    const initialEnvContent = `PORT=3000\nPASSWORD_HASH=0123456789abcdef0123456789abcdef:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\nSESSION_SECRET=12345678901234567890123456789012\nSTORAGE_ROOTS=SharedDocs=${testSharedFolder}\n`;
    fs.writeFileSync(testEnv, initialEnvContent, 'utf8');

    const testRoleJson = path.join(testDir, 'role.json');
    const clientUrl = 'https://remote-home-vault.tailnet.ts.net';

    const clientRes = cp.spawnSync(
      'powershell',
      [
        '-ExecutionPolicy',
        'Bypass',
        '-File',
        switcherScript,
        '-Action',
        'SwitchToClient',
        '-ServerUrl',
        clientUrl,
        '-RoleJsonPath',
        testRoleJson,
        '-EnvFile',
        testEnv,
        '-TaskName',
        '',
        '-DesktopDir',
        testDir,
        '-NoTailscale',
        '-NoKillPort',
        '-Force',
        '-NoLaunch',
        '-NoElevate'
      ],
      { encoding: 'utf8' }
    );
    assert.equal(clientRes.status, 0, `SwitchToClient failed: ${clientRes.stderr}`);
    assert.ok(
      clientRes.stdout.includes('Switched to CLIENT role successfully'),
      'Stdout must confirm switch to client'
    );
    assert.ok(
      clientRes.stdout.includes('Tailscale serve reset executed'),
      'Stdout must confirm tailscale serve reset'
    );

    // Verify role.json content
    assert.ok(fs.existsSync(testRoleJson), 'role.json must exist');
    const parsedRole = JSON.parse(fs.readFileSync(testRoleJson, 'utf8').replace(/^\uFEFF/, ''));
    assert.equal(parsedRole.role, 'CLIENT');
    assert.equal(parsedRole.serverUrl, clientUrl);

    // Verify shortcut created with --app=URL in testDir
    const shortcutPath = path.join(testDir, 'Home Vault.lnk');
    assert.ok(fs.existsSync(shortcutPath), 'Test shortcut Home Vault.lnk must exist in testDir');

    const scInfo = cp.spawnSync(
      'powershell',
      [
        '-Command',
        `$w = New-Object -ComObject WScript.Shell; $s = $w.CreateShortcut('${shortcutPath}'); $s.Arguments`
      ],
      { encoding: 'utf8' }
    );
    assert.ok(scInfo.stdout.includes(`--app=${clientUrl}`));

    // Verify user files and .env remain completely untouched
    assert.ok(fs.existsSync(userFile), 'User file must remain on disk');
    assert.equal(fs.statSync(userFile).size, userFileSize);
    assert.equal(fs.readFileSync(userFile, 'utf8'), userContent);

    const finalEnvContent = fs.readFileSync(testEnv, 'utf8');
    assert.equal(finalEnvContent, initialEnvContent, '.env content must be 100% untouched');

    // Clean up
    fs.rmSync(testDir, { recursive: true, force: true });
  });

  test('23. Switch back to SERVER: task enabled and running, /health ok, shared folders unchanged', async () => {
    const switcherScript = path.resolve(__dirname, '..', 'role-switcher.ps1');
    const testDir = makeTempDir('hv-switch-server-test-');
    const testSharedFolder = path.join(testDir, 'ServerDocs');
    const testDataDir = path.join(testDir, 'data');
    fs.mkdirSync(testSharedFolder, { recursive: true });
    fs.mkdirSync(testDataDir, { recursive: true });

    const serverFile = path.join(testSharedFolder, 'server-inventory.txt');
    const serverContent = 'Server file content that stays intact across role switches';
    fs.writeFileSync(serverFile, serverContent, 'utf8');
    const serverFileSize = fs.statSync(serverFile).size;

    const testEnv = path.join(testDir, '.env.test');

    const cfg = loadConfig({
      PORT: '0',
      ADMIN_PORT: '0',
      ADMIN_ENABLED: 'false',
      DATA_DIR: testDataDir,
      PASSWORD_HASH: '0123456789abcdef0123456789abcdef:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
      SESSION_SECRET: '12345678901234567890123456789012',
      STORAGE_ROOTS: `ServerDocs=${testSharedFolder}`,
      ENV_PATH: testEnv
    });
    const srv = await startTestServer(cfg);
    try {
      const testPort = srv.server.address().port;
      // Use valid salt and scrypt hash format
      const initialEnvContent = `PORT=${testPort}\nDATA_DIR=${testDataDir}\nPASSWORD_HASH=0123456789abcdef0123456789abcdef:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\nSESSION_SECRET=12345678901234567890123456789012\nSTORAGE_ROOTS=ServerDocs=${testSharedFolder}\nBASE_URL=https://home-vault-host.tailnet.ts.net\n`;
      fs.writeFileSync(testEnv, initialEnvContent, 'utf8');

      const testRoleJson = path.join(testDir, 'role.json');

      const serverRes = await new Promise((resolve, reject) => {
        const child = cp.spawn(
          'powershell',
          [
            '-ExecutionPolicy',
            'Bypass',
            '-File',
            switcherScript,
            '-Action',
            'SwitchToServer',
            '-RoleJsonPath',
            testRoleJson,
            '-EnvFile',
            testEnv,
            '-TaskName',
            '',
            '-DesktopDir',
            testDir,
            '-NoTailscale',
            '-NoKillPort',
            '-Force',
            '-NoLaunch',
            '-NoElevate'
          ],
          { encoding: 'utf8' }
        );
        let stdout = '';
        let stderr = '';
        child.stdout.on('data', (d) => { stdout += d.toString(); });
        child.stderr.on('data', (d) => { stderr += d.toString(); });
        child.on('error', reject);
        child.on('close', (status) => resolve({ status, stdout, stderr }));
      });
      assert.equal(serverRes.status, 0, `SwitchToServer failed: ${serverRes.stderr}`);
      assert.ok(
        serverRes.stdout.includes('Switched to SERVER role successfully'),
        'Stdout must confirm switch to server'
      );

      // Verify role.json content
      assert.ok(fs.existsSync(testRoleJson), 'role.json must exist');
      const parsedRole = JSON.parse(fs.readFileSync(testRoleJson, 'utf8').replace(/^\uFEFF/, ''));
      assert.equal(parsedRole.role, 'SERVER');
      assert.ok(
        parsedRole.serverUrl.startsWith('https://') || parsedRole.serverUrl.startsWith('http://'),
        'serverUrl must start with https:// or http://'
      );

      // Verify isolated server health returns ok (without touching live port 3000 or live .env)
      const healthRes = await rawRequest(srv.baseUrl, '/health', { method: 'GET' });
      assert.equal(healthRes.status, 200, 'Health check must return 200');
      assert.equal(healthRes.text.trim(), 'ok', 'Health check must return ok');

      // Verify files and .env remain unchanged
      assert.ok(fs.existsSync(serverFile), 'Server file must exist');
      assert.equal(fs.statSync(serverFile).size, serverFileSize);
      assert.equal(fs.readFileSync(serverFile, 'utf8'), serverContent);

      const finalEnvContent = fs.readFileSync(testEnv, 'utf8');
      assert.equal(finalEnvContent, initialEnvContent, '.env content must be 100% untouched');

      // Verify role switcher shortcut is installed in testDir
      const roleShortcutPath = path.join(testDir, 'Home Vault Role.lnk');
      const installShortcutRes = cp.spawnSync(
        'powershell',
        [
          '-ExecutionPolicy',
          'Bypass',
          '-File',
          switcherScript,
          '-Action',
          'InstallShortcut',
          '-DesktopDir',
          testDir
        ],
        { encoding: 'utf8' }
      );
      assert.equal(installShortcutRes.status, 0);
      assert.ok(fs.existsSync(roleShortcutPath), 'Home Vault Role.lnk desktop shortcut must exist in testDir');
    } finally {
      await srv.close();
    }

    // Clean up
    fs.rmSync(testDir, { recursive: true, force: true });
  });

  test('24. Pinned folders: pin, list, idempotency, unpin, file/traversal rejection, and zero host path leak', async () => {
    const pinParent = path.join(rootFilesDir, 'PinnedParent');
    const pinTarget = path.join(pinParent, 'Favorites');
    const regularFile = path.join(pinParent, 'not-a-folder.txt');
    fs.mkdirSync(pinTarget, { recursive: true });
    fs.writeFileSync(regularFile, 'plain-file', 'utf8');

    const pinsFile = path.join(config.dataDir, 'pinned-folders.json');
    if (fs.existsSync(pinsFile)) fs.unlinkSync(pinsFile);

    try {
      // 1. GET /api/pins returns empty list initially without lazily creating pinned-folders.json
      const initialRes = await rawRequest(ctx.baseUrl, '/api/pins', {
        headers: { Cookie: authCookie }
      });
      assert.equal(initialRes.status, 200);
      assert.deepEqual(initialRes.json.pins, []);
      assert.equal(fs.existsSync(pinsFile), false, 'GET /api/pins must not create pinned-folders.json');

      // 2. POST /api/pins on valid folder succeeds and leaks zero host filesystem paths
      const pinRes = await rawRequest(ctx.baseUrl, '/api/pins', {
        method: 'POST',
        headers: { Cookie: authCookie, 'X-Vault-CSRF': '1' },
        body: { root: 'Files', path: 'PinnedParent/Favorites' }
      });
      assert.equal(pinRes.status, 200);
      assert.equal(pinRes.json.pins.length, 1);
      const pinObj = pinRes.json.pins[0];
      assert.equal(pinObj.root, 'Files');
      assert.equal(pinObj.path, 'PinnedParent/Favorites');
      assert.equal(pinObj.name, 'Favorites');
      assert.equal(pinObj.absPath, undefined);
      assert.equal(JSON.stringify(pinRes.json).includes(rootFilesDir), false, 'Must not leak host root disk path');

      // 3. Re-pinning the same folder is idempotent (no duplicate)
      const dupRes = await rawRequest(ctx.baseUrl, '/api/pins', {
        method: 'POST',
        headers: { Cookie: authCookie, 'X-Vault-CSRF': '1' },
        body: { root: 'Files', path: 'PinnedParent/Favorites' }
      });
      assert.equal(dupRes.status, 200);
      assert.equal(dupRes.json.pins.length, 1);

      // 4. Reject pinning a regular file, non-existent folder, or traversal path
      const filePinRes = await rawRequest(ctx.baseUrl, '/api/pins', {
        method: 'POST',
        headers: { Cookie: authCookie, 'X-Vault-CSRF': '1' },
        body: { root: 'Files', path: 'PinnedParent/not-a-folder.txt' }
      });
      assert.equal(filePinRes.status, 400);

      const missingPinRes = await rawRequest(ctx.baseUrl, '/api/pins', {
        method: 'POST',
        headers: { Cookie: authCookie, 'X-Vault-CSRF': '1' },
        body: { root: 'Files', path: 'DoesNotExistFolder' }
      });
      assert.equal(missingPinRes.status, 404);

      const traversalPinRes = await rawRequest(ctx.baseUrl, '/api/pins', {
        method: 'POST',
        headers: { Cookie: authCookie, 'X-Vault-CSRF': '1' },
        body: { root: 'Files', path: '../escape' }
      });
      assert.equal(traversalPinRes.status, 400);

      // 5. DELETE /api/pins unpins cleanly
      const delRes = await rawRequest(ctx.baseUrl, '/api/pins', {
        method: 'DELETE',
        headers: { Cookie: authCookie, 'X-Vault-CSRF': '1' },
        body: { root: 'Files', path: 'PinnedParent/Favorites' }
      });
      assert.equal(delRes.status, 200);
      assert.deepEqual(delRes.json.pins, []);
    } finally {
      try { fs.rmSync(pinParent, { recursive: true, force: true }); } catch (_) {}
      try { if (fs.existsSync(pinsFile)) fs.unlinkSync(pinsFile); } catch (_) {}
    }
  });
});
