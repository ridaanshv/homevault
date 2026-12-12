'use strict';

const { test, describe, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const crypto = require('node:crypto');
const { execFileSync } = require('node:child_process');

const { hashPassword } = require('../src/auth');
const { createApp } = require('../src/app');

// Modules to be implemented in Step 2 (will fail in Step 1 RED run)
let createAdminServer;
let shareValidation;
try {
  ({ createAdminServer } = require('../src/admin'));
} catch (_) {}
try {
  shareValidation = require('../src/share-validation');
} catch (_) {}

function sha256File(filePath) {
  return crypto.createHash('sha256').update(fs.readFileSync(filePath)).digest('hex');
}

function httpRequest(port, method, urlPath, { headers = {}, body = null, hostHeader } = {}) {
  return new Promise((resolve, reject) => {
    const payload = body !== null
      ? (typeof body === 'string' ? body : JSON.stringify(body))
      : null;

    const reqHeaders = { ...headers };
    if (payload !== null && !reqHeaders['Content-Type'] && !reqHeaders['content-type']) {
      reqHeaders['Content-Type'] = 'application/json';
    }
    if (payload !== null) {
      reqHeaders['Content-Length'] = Buffer.byteLength(payload);
    }
    if (hostHeader !== undefined) {
      reqHeaders.Host = hostHeader;
    }

    const req = http.request(
      {
        hostname: '127.0.0.1',
        port,
        path: urlPath,
        method,
        headers: reqHeaders,
        agent: false,
        setHost: hostHeader === undefined
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const raw = Buffer.concat(chunks).toString('utf8');
          let json = null;
          try {
            json = JSON.parse(raw);
          } catch (_) {}
          resolve({
            status: res.statusCode,
            headers: res.headers,
            raw,
            json
          });
        });
      }
    );
    req.on('error', reject);
    if (payload !== null) req.write(payload);
    req.end();
  });
}

function extractCookies(setCookieHeader) {
  if (!setCookieHeader) return '';
  const list = Array.isArray(setCookieHeader) ? setCookieHeader : [setCookieHeader];
  return list.map((c) => c.split(';')[0]).join('; ');
}

describe('Server-Only Admin Page & Share Management TDD Suite', () => {
  let tmpBase;
  let dataDir;
  let shareA;
  let shareB;
  let shareC;
  let shareD;
  let envPath;
  let envBakPath;
  let canaryFileA;
  let canaryHashBefore;

  const PASSWORD = 'Throwaway-Admin-Pass-99!';
  const PASSWORD_HASH = hashPassword(PASSWORD);
  const SESSION_SECRET = 'CANARY_SECRET_99887766554433221100_DO_NOT_LEAK_EVER';
  const CANARY_FILE_CONTENT = 'CANARY_FILE_BODY_SECRET_TOKEN_77665544';

  let mainServer;
  let mainPort;
  let adminServer;
  let adminPort;
  let appBundle;
  let adminBundle;
  let config;

  before(async () => {
    tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), 'hv-admin-tdd-'));
    dataDir = path.join(tmpBase, 'data');
    shareA = path.join(tmpBase, 'ShareA');
    shareB = path.join(tmpBase, 'ShareB');
    shareC = path.join(tmpBase, 'ShareC');
    shareD = path.join(tmpBase, 'ShareD');

    fs.mkdirSync(dataDir, { recursive: true });
    fs.mkdirSync(shareA, { recursive: true });
    fs.mkdirSync(shareB, { recursive: true });
    fs.mkdirSync(shareC, { recursive: true });
    fs.mkdirSync(shareD, { recursive: true });

    canaryFileA = path.join(shareA, 'canary-doc.txt');
    fs.writeFileSync(canaryFileA, CANARY_FILE_CONTENT, 'utf8');
    canaryHashBefore = sha256File(canaryFileA);

    fs.writeFileSync(path.join(shareB, 'secret-b-file.txt'), CANARY_FILE_CONTENT, 'utf8');
    fs.mkdirSync(path.join(shareB, 'SubFolder1'), { recursive: true });
    fs.mkdirSync(path.join(shareB, 'Windows'), { recursive: true }); // forbidden subfolder name in browser

    fs.writeFileSync(path.join(shareC, 'c-note.txt'), 'File in ShareC', 'utf8');
    fs.writeFileSync(path.join(shareD, 'd-note.txt'), 'File in ShareD', 'utf8');

    envPath = path.join(tmpBase, '.env');
    envBakPath = path.join(tmpBase, '.env.bak');
    const envContent = [
      'PORT=0',
      'ADMIN_PORT=0',
      'ADMIN_ENABLED=true',
      `PASSWORD_HASH=${PASSWORD_HASH}`,
      `SESSION_SECRET=${SESSION_SECRET}`,
      `DATA_DIR=${dataDir}`,
      `STORAGE_ROOTS=ShareA|${shareA}`,
      'MAX_UPLOAD_MB=100',
      'MIN_FREE_DISK_MB=0',
      ''
    ].join('\r\n');
    fs.writeFileSync(envPath, envContent, 'utf8');
    fs.writeFileSync(envBakPath, 'ORIGINAL_ENV_BAK_DO_NOT_TOUCH', 'utf8');

    const realShareA = fs.realpathSync.native(shareA);
    config = {
      port: 0,
      adminPort: 0,
      adminEnabled: true,
      envPath,
      passwordHash: PASSWORD_HASH,
      sessionSecret: SESSION_SECRET,
      dataDir,
      roots: new Map([
        ['ShareA', { name: 'ShareA', configuredPath: shareA, realPath: realShareA }]
      ]),
      maxUploadBytes: 100 * 1024 * 1024,
      minFreeDiskBytes: 0,
      searchMaxEntries: 10000,
      searchRescanMs: 0,
      baseUrl: ''
    };

    appBundle = createApp(config);
    mainServer = http.createServer(appBundle.app);
    await new Promise((resolve) => mainServer.listen(0, '127.0.0.1', resolve));
    mainPort = mainServer.address().port;
    config.port = mainPort;

    if (typeof createAdminServer === 'function') {
      adminBundle = createAdminServer(config, {
        logger: appBundle.logger,
        searchIndex: appBundle.searchIndex
      });
      adminServer = adminBundle.server;
      await new Promise((resolve) => adminServer.listen(0, '127.0.0.1', resolve));
      adminPort = adminServer.address().port;
      config.adminPort = adminPort;
    }
  });

  after(async () => {
    if (adminBundle && adminBundle.close) {
      await adminBundle.close();
    } else if (adminServer) {
      await new Promise((resolve) => adminServer.close(resolve));
    }
    if (appBundle && appBundle.closeResources) {
      appBundle.closeResources();
    }
    if (mainServer) {
      await new Promise((resolve) => mainServer.close(resolve));
    }
    if (tmpBase && fs.existsSync(tmpBase)) {
      fs.rmSync(tmpBase, { recursive: true, force: true });
    }
  });

  function readAuditEvents() {
    const auditFile = path.join(dataDir, 'logs', 'audit.jsonl');
    if (!fs.existsSync(auditFile)) return [];
    return fs
      .readFileSync(auditFile, 'utf8')
      .trim()
      .split('\n')
      .filter(Boolean)
      .map((line) => JSON.parse(line));
  }

  test('1. Topology: Admin listener binds only to 127.0.0.1, main server returns 404 for /admin and /admin-api, ADMIN_ENABLED=false disables admin listener', async () => {
    assert.equal(typeof createAdminServer, 'function', 'createAdminServer must be exported from src/admin.js');
    assert.ok(adminServer && adminPort > 0, 'Admin server must be listening');
    assert.equal(adminServer.address().address, '127.0.0.1', 'Admin server must bind strictly to 127.0.0.1');

    // Main server must return 404 for /admin, /admin.html, /admin-api/*, and share modification routes
    for (const p of ['/admin', '/admin/', '/admin.html', '/admin.js', '/admin-api/shares', '/admin-api/session']) {
      const res = await httpRequest(mainPort, 'GET', p);
      assert.equal(res.status, 404, `Main port must return 404 for ${p}, got ${res.status}`);
    }

    // Main server must also reject POST /admin-api/shares/add
    const mainPost = await httpRequest(mainPort, 'POST', '/admin-api/shares/add', {
      headers: { 'X-Vault-CSRF': '1' },
      body: { name: 'ShareB', path: shareB, password: PASSWORD }
    });
    assert.equal(mainPost.status, 404, 'Main port must return 404 on POST /admin-api/shares/add');

    // Verify ADMIN_ENABLED=false in config disables admin listener
    const { loadConfig } = require('../src/config');
    const prevEnabled = process.env.ADMIN_ENABLED;
    const prevHash = process.env.PASSWORD_HASH;
    const prevSecret = process.env.SESSION_SECRET;
    const prevData = process.env.DATA_DIR;
    const prevRoots = process.env.STORAGE_ROOTS;
    try {
      process.env.ADMIN_ENABLED = 'false';
      process.env.PASSWORD_HASH = PASSWORD_HASH;
      process.env.SESSION_SECRET = SESSION_SECRET;
      process.env.DATA_DIR = dataDir;
      process.env.STORAGE_ROOTS = `ShareA|${shareA}`;
      const disabledCfg = loadConfig();
      assert.equal(disabledCfg.adminEnabled, false, 'loadConfig must set adminEnabled=false when ADMIN_ENABLED=false');
    } finally {
      if (prevEnabled === undefined) delete process.env.ADMIN_ENABLED; else process.env.ADMIN_ENABLED = prevEnabled;
      if (prevHash === undefined) delete process.env.PASSWORD_HASH; else process.env.PASSWORD_HASH = prevHash;
      if (prevSecret === undefined) delete process.env.SESSION_SECRET; else process.env.SESSION_SECRET = prevSecret;
      if (prevData === undefined) delete process.env.DATA_DIR; else process.env.DATA_DIR = prevData;
      if (prevRoots === undefined) delete process.env.STORAGE_ROOTS; else process.env.STORAGE_ROOTS = prevRoots;
    }
  });

  test('2. Request blocking on admin listener: bad Host, foreign/null Origin, missing CSRF, Forwarded/Tailscale headers, unauth /admin-api/*, and security headers', async () => {
    assert.ok(adminPort > 0, 'Admin server required');

    // 2a. Bad Host headers (DNS rebinding & Tailscale hostname rejection)
    const badHosts = [
      'evil.example',
      `evil.example:${adminPort}`,
      `100.100.1.1:${adminPort}`,
      `example-host.ts.net:${adminPort}`,
      '127.0.0.1', // missing port
      `127.0.0.1:${mainPort}` // wrong port
    ];
    for (const h of badHosts) {
      const res = await httpRequest(adminPort, 'GET', '/admin-api/session', { hostHeader: h });
      assert.equal(res.status, 403, `Expected 403 for Host "${h}", got ${res.status}`);
    }
    let audits = readAuditEvents();
    assert.ok(
      audits.some((e) => e.event === 'admin_request_blocked' && e.reason === 'bad_host'),
      'Expected audit log entry admin_request_blocked with reason=bad_host'
    );

    // 2b. Foreign Origin and Origin: null
    const badOrigins = [
      'https://evil.example',
      'http://evil.example',
      `http://127.0.0.1:${mainPort}`,
      `http://localhost:${mainPort}`,
      'null'
    ];
    for (const orig of badOrigins) {
      const res = await httpRequest(adminPort, 'POST', '/admin-api/login', {
        headers: {
          Origin: orig,
          'X-Vault-CSRF': '1'
        },
        body: { password: PASSWORD }
      });
      assert.equal(res.status, 403, `Expected 403 for Origin "${orig}", got ${res.status}`);
    }
    audits = readAuditEvents();
    assert.ok(
      audits.some((e) => e.event === 'admin_request_blocked' && e.reason === 'bad_origin'),
      'Expected audit log entry admin_request_blocked with reason=bad_origin'
    );

    // 2c. Missing CSRF header on POST/DELETE
    const noCsrf = await httpRequest(adminPort, 'POST', '/admin-api/login', {
      body: { password: PASSWORD }
    });
    assert.equal(noCsrf.status, 403, 'Expected 403 when CSRF header is missing on POST');
    audits = readAuditEvents();
    assert.ok(
      audits.some((e) => e.event === 'admin_request_blocked' && e.reason === 'missing_csrf'),
      'Expected audit log entry admin_request_blocked with reason=missing_csrf'
    );

    // 2d. Proxy / Forwarded / Tailscale headers must be rejected
    const forbiddenHeaders = [
      { 'X-Forwarded-For': '100.64.0.2' },
      { 'X-Forwarded-Host': `127.0.0.1:${adminPort}` },
      { Forwarded: 'for=127.0.0.1' },
      { 'Tailscale-User-Login': 'user@example.com' },
      { 'Tailscale-User-Name': 'User' }
    ];
    for (const hdr of forbiddenHeaders) {
      const res = await httpRequest(adminPort, 'GET', '/admin-api/session', {
        headers: hdr
      });
      assert.equal(res.status, 403, `Expected 403 for header ${JSON.stringify(hdr)}, got ${res.status}`);
    }
    audits = readAuditEvents();
    assert.ok(
      audits.some((e) => e.event === 'admin_request_blocked' && e.reason === 'forwarded_header'),
      'Expected audit log entry admin_request_blocked with reason=forwarded_header'
    );

    // 2e. Unauthenticated /admin-api/shares rejected with 401 and logged
    const unauthRes = await httpRequest(adminPort, 'GET', '/admin-api/shares');
    assert.equal(unauthRes.status, 401, 'Expected 401 for unauthenticated /admin-api/shares');
    audits = readAuditEvents();
    assert.ok(
      audits.some((e) => e.event === 'admin_request_blocked' && e.reason === 'unauth'),
      'Expected audit log entry admin_request_blocked with reason=unauth'
    );

    // 2f. Security headers on admin page (Cache-Control: no-store, CSP frame-ancestors 'none' and no unsafe-inline)
    const pageRes = await httpRequest(adminPort, 'GET', '/');
    assert.equal(pageRes.status, 200, 'Admin root page should return 200');
    assert.equal(pageRes.headers['cache-control'], 'no-store', 'Admin responses must set Cache-Control: no-store');
    const csp = String(pageRes.headers['content-security-policy'] || '');
    assert.ok(csp.includes("frame-ancestors 'none'"), `CSP must include frame-ancestors 'none', got: ${csp}`);
    assert.ok(csp.includes("script-src 'self'"), `CSP must include script-src 'self', got: ${csp}`);
    assert.ok(!csp.includes('unsafe-inline'), `CSP must not allow unsafe-inline, got: ${csp}`);
  });

  test('3. Auth isolation & lifecycle: cookie separation, logout revocation, 15m expiry, and rate-limit lockout', async () => {
    assert.ok(adminPort > 0, 'Admin server required');

    // Login to main server and get hv_session cookie
    const mainLogin = await httpRequest(mainPort, 'POST', '/auth/login', {
      headers: { 'X-Vault-CSRF': '1' },
      body: { password: PASSWORD }
    });
    assert.equal(mainLogin.status, 200);
    const mainCookie = extractCookies(mainLogin.headers['set-cookie']);
    assert.ok(mainCookie.includes('hv_session='), 'Main login must issue hv_session');

    // Main session cookie must NOT work on admin listener
    const crossToAdmin = await httpRequest(adminPort, 'GET', '/admin-api/shares', {
      headers: { Cookie: mainCookie }
    });
    assert.equal(crossToAdmin.status, 401, 'Main hv_session cookie must be rejected on admin listener');

    // Login to admin server
    const adminLogin = await httpRequest(adminPort, 'POST', '/admin-api/login', {
      headers: {
        Origin: `http://127.0.0.1:${adminPort}`,
        'X-Vault-CSRF': '1'
      },
      body: { password: PASSWORD }
    });
    assert.equal(adminLogin.status, 200, 'Admin login should succeed');
    const rawSetCookie = (adminLogin.headers['set-cookie'] || []).join('; ');
    assert.ok(/hv_admin_session=/i.test(rawSetCookie), 'Admin cookie must be named hv_admin_session');
    assert.ok(/HttpOnly/i.test(rawSetCookie), 'Admin cookie must be HttpOnly');
    assert.ok(/SameSite=Strict/i.test(rawSetCookie), 'Admin cookie must have SameSite=Strict');

    const adminCookie = extractCookies(adminLogin.headers['set-cookie']);

    // Admin cookie must NOT work on main server
    const crossToMain = await httpRequest(mainPort, 'GET', '/api/roots', {
      headers: { Cookie: adminCookie }
    });
    assert.equal(crossToMain.status, 401, 'Admin hv_admin_session cookie must be rejected on main server');

    // Admin cookie works on admin server
    const sharesRes = await httpRequest(adminPort, 'GET', '/admin-api/shares', {
      headers: { Cookie: adminCookie }
    });
    assert.equal(sharesRes.status, 200, 'Admin cookie must authenticate /admin-api/shares');

    // Logout revokes admin cookie server-side
    const logoutRes = await httpRequest(adminPort, 'POST', '/admin-api/logout', {
      headers: {
        Cookie: adminCookie,
        'X-Vault-CSRF': '1'
      }
    });
    assert.equal(logoutRes.status, 200);

    const replayAfterLogout = await httpRequest(adminPort, 'GET', '/admin-api/shares', {
      headers: { Cookie: adminCookie }
    });
    assert.equal(replayAfterLogout.status, 401, 'Replaying admin cookie after logout must return 401');

    // 15-minute expiry check: forge/backdate a session older than 15 minutes using cookie-session keys or test helper
    assert.equal(typeof adminBundle.createSessionCookieForTest, 'function', 'adminBundle should expose createSessionCookieForTest for expiry verification');
    const expiredCookie = adminBundle.createSessionCookieForTest({
      authenticated: true,
      iat: Date.now() - (16 * 60 * 1000),
      lastActive: Date.now() - (16 * 60 * 1000)
    });
    const expiredRes = await httpRequest(adminPort, 'GET', '/admin-api/shares', {
      headers: { Cookie: expiredCookie }
    });
    assert.equal(expiredRes.status, 401, 'Admin session older than 15 minutes must be rejected with 401');

    // Rate-limit lockout after wrong passwords (tested on a dedicated throwaway admin server so we don't lock out subsequent tests)
    const rlAdmin = createAdminServer(config, {
      logger: appBundle.logger,
      searchIndex: appBundle.searchIndex
    });
    await new Promise((resolve) => rlAdmin.server.listen(0, '127.0.0.1', resolve));
    const rlPort = rlAdmin.server.address().port;
    try {
      const statuses = [];
      for (let i = 0; i < 6; i++) {
        const r = await httpRequest(rlPort, 'POST', '/admin-api/login', {
          headers: { 'X-Vault-CSRF': '1' },
          body: { password: `wrong-pass-${i}` }
        });
        statuses.push(r.status);
      }
      assert.ok(statuses.slice(0, 5).every((s) => s === 401), `First 5 wrong logins should return 401, got ${statuses}`);
      assert.equal(statuses[5], 429, `6th wrong login must be rate-limited with 429, got ${statuses[5]}`);
      const audits = readAuditEvents();
      assert.ok(audits.some((e) => e.event === 'admin_login_failure'), 'Must log admin_login_failure');
    } finally {
      await rlAdmin.close();
    }
  });

  test('4. Step-up confirmation: adding or removing a share without password or with wrong password fails and changes nothing', async () => {
    const loginRes = await httpRequest(adminPort, 'POST', '/admin-api/login', {
      headers: { 'X-Vault-CSRF': '1' },
      body: { password: PASSWORD }
    });
    assert.equal(loginRes.status, 200);
    const cookie = extractCookies(loginRes.headers['set-cookie']);

    // Add without password
    const addNoPass = await httpRequest(adminPort, 'POST', '/admin-api/shares/add', {
      headers: { Cookie: cookie, 'X-Vault-CSRF': '1' },
      body: { name: 'ShareB', path: shareB }
    });
    assert.equal(addNoPass.status, 401, 'Add share without step-up password must return 401');

    // Add with wrong password
    const addWrongPass = await httpRequest(adminPort, 'POST', '/admin-api/shares/add', {
      headers: { Cookie: cookie, 'X-Vault-CSRF': '1' },
      body: { name: 'ShareB', path: shareB, password: 'WrongStepUpPassword!' }
    });
    assert.equal(addWrongPass.status, 401, 'Add share with wrong step-up password must return 401');

    // Remove with wrong password
    const remWrongPass = await httpRequest(adminPort, 'POST', '/admin-api/shares/remove', {
      headers: { Cookie: cookie, 'X-Vault-CSRF': '1' },
      body: { name: 'ShareA', password: 'WrongStepUpPassword!' }
    });
    assert.equal(remWrongPass.status, 401, 'Remove share with wrong step-up password must return 401');

    // Verify nothing changed and audit event logged
    assert.equal(config.roots.size, 1);
    assert.ok(config.roots.has('ShareA'));
    const audits = readAuditEvents();
    assert.ok(
      audits.some((e) => e.event === 'admin_step_up_failure'),
      'Failed step-up confirmation must log admin_step_up_failure'
    );
  });

  test('5. Validation table & parity test between src/share-validation.js and manage-shares.ps1', async () => {
    assert.ok(shareValidation, 'src/share-validation.js must be loadable');

    const projectDir = path.resolve(__dirname, '..');
    const parentOfProject = path.dirname(projectDir);
    const childOfProject = path.join(projectDir, 'src');
    const parentOfDataDir = path.dirname(dataDir);
    const childOfDataDir = path.join(dataDir, 'logs');
    fs.mkdirSync(childOfDataDir, { recursive: true });

    const childOfShareA = path.join(shareA, 'NestedInsideShareA');
    fs.mkdirSync(childOfShareA, { recursive: true });
    const parentOfShareA = path.dirname(shareA);

    const fileNotDir = path.join(tmpBase, 'just-a-file.txt');
    fs.writeFileSync(fileNotDir, 'hello', 'utf8');

    const dotGitFolder = path.join(tmpBase, 'HasGit');
    fs.mkdirSync(path.join(dotGitFolder, '.git'), { recursive: true });

    const dotEnvFolder = path.join(tmpBase, 'HasEnv');
    fs.mkdirSync(dotEnvFolder, { recursive: true });
    fs.writeFileSync(path.join(dotEnvFolder, '.env'), 'SECRET=1', 'utf8');

    // Create a junction pointing to C:\Windows
    const junctionToWindows = path.join(tmpBase, 'JunctionWin');
    let junctionCreated = false;
    try {
      fs.symlinkSync('C:\\Windows', junctionToWindows, 'junction');
      junctionCreated = true;
    } catch (_) {}

    const existingShares = [
      { name: 'ShareA', configuredPath: shareA, realPath: fs.realpathSync.native(shareA) }
    ];
    const validationContext = {
      projectDir,
      dataDir,
      existingShares
    };

    const cases = [
      { label: 'valid_share_b', name: 'ShareB', targetPath: shareB, expectValid: true },
      { label: 'relative_path', name: 'RelShare', targetPath: 'relative\\folder', expectValid: false },
      { label: 'non_existent', name: 'Missing', targetPath: path.join(tmpBase, 'does-not-exist-999'), expectValid: false },
      { label: 'file_not_dir', name: 'FileShare', targetPath: fileNotDir, expectValid: false },
      { label: 'drive_root', name: 'CRoot', targetPath: 'C:\\', expectValid: false },
      { label: 'user_profile', name: 'Profile', targetPath: os.homedir(), expectValid: false },
      { label: 'c_users', name: 'UsersRoot', targetPath: 'C:\\Users', expectValid: false },
      { label: 'c_windows', name: 'WinDir', targetPath: 'C:\\Windows', expectValid: false },
      { label: 'c_windows_child', name: 'WinSub', targetPath: 'C:\\Windows\\System32', expectValid: false },
      { label: 'c_program_files', name: 'ProgFiles', targetPath: 'C:\\Program Files', expectValid: false },
      { label: 'c_program_files_x86', name: 'ProgFiles86', targetPath: 'C:\\Program Files (x86)', expectValid: false },
      { label: 'c_programdata', name: 'ProgData', targetPath: 'C:\\ProgramData', expectValid: false },
      { label: 'project_dir', name: 'ProjDir', targetPath: projectDir, expectValid: false },
      { label: 'project_parent', name: 'ProjParent', targetPath: parentOfProject, expectValid: false },
      { label: 'project_child', name: 'ProjChild', targetPath: childOfProject, expectValid: false },
      { label: 'data_dir', name: 'DataDir', targetPath: dataDir, expectValid: false },
      { label: 'data_parent', name: 'DataParent', targetPath: parentOfDataDir, expectValid: false },
      { label: 'data_child', name: 'DataChild', targetPath: childOfDataDir, expectValid: false },
      { label: 'unc_path', name: 'UncShare', targetPath: '\\\\127.0.0.1\\c$\\Users', expectValid: false },
      { label: 'ads_path', name: 'AdsShare', targetPath: `${shareB}:hiddenstream`, expectValid: false },
      { label: 'reserved_device_con', name: 'ConShare', targetPath: path.join(tmpBase, 'CON'), expectValid: false },
      { label: 'trailing_dot', name: 'DotShare', targetPath: `${shareB}.`, expectValid: false },
      { label: 'trailing_space', name: 'SpaceShare', targetPath: `${shareB} `, expectValid: false },
      { label: 'null_byte_path', name: 'NullPath', targetPath: `${shareB}\0evil`, expectValid: false },
      { label: 'already_shared_path', name: 'NewNameSamePath', targetPath: shareA, expectValid: false },
      { label: 'child_of_existing_share', name: 'OverlapChild', targetPath: childOfShareA, expectValid: false },
      { label: 'parent_of_existing_share', name: 'OverlapParent', targetPath: parentOfShareA, expectValid: false },
      { label: 'duplicate_name_case_insensitive', name: 'sharea', targetPath: shareB, expectValid: false },
      { label: 'invalid_name_chars', name: 'Bad/Name!', targetPath: shareB, expectValid: false },
      { label: 'name_too_long_41_chars', name: 'A'.repeat(41), targetPath: shareB, expectValid: false }
    ];

    if (junctionCreated) {
      cases.push({
        label: 'junction_to_windows',
        name: 'JunctionWin',
        targetPath: junctionToWindows,
        expectValid: false
      });
    }

    // 5a. Check JS validation module and HTTP endpoint on every case
    const loginRes = await httpRequest(adminPort, 'POST', '/admin-api/login', {
      headers: { 'X-Vault-CSRF': '1' },
      body: { password: PASSWORD }
    });
    const cookie = extractCookies(loginRes.headers['set-cookie']);

    for (const c of cases) {
      const jsResult = shareValidation.validateCandidateShare(c.name, c.targetPath, validationContext);
      assert.equal(
        jsResult.valid,
        c.expectValid,
        `JS validateCandidateShare mismatch on case "${c.label}": expected valid=${c.expectValid}, got valid=${jsResult.valid} (${jsResult.error || 'ok'})`
      );

      if (!c.expectValid) {
        const apiRes = await httpRequest(adminPort, 'POST', '/admin-api/shares/add', {
          headers: { Cookie: cookie, 'X-Vault-CSRF': '1' },
          body: { name: c.name, path: c.targetPath, password: PASSWORD }
        });
        assert.equal(
          apiRes.status,
          400,
          `Admin API /admin-api/shares/add must reject invalid case "${c.label}" with 400, got ${apiRes.status}`
        );
      }
    }

    // 5b. Parity test with manage-shares.ps1 across the table of cases (using a temp .env and -NoRestart)
    // We batch-verify via a single PowerShell invocation that dots/loads manage-shares.ps1 or calls it per case
    const psTestEnv = path.join(tmpBase, '.env.ps-parity');
    const psScriptPath = path.join(projectDir, 'manage-shares.ps1');
    const parityCasesForPs = cases.filter((c) => !c.targetPath.includes('\0')); // null byte cannot be passed as CLI arg in Windows CreateProcess

    const psHarnessFile = path.join(tmpBase, 'run-ps-parity.ps1');
    const casesJsonFile = path.join(tmpBase, 'parity-cases.json');
    fs.writeFileSync(casesJsonFile, JSON.stringify(parityCasesForPs), 'utf8');

    const psHarnessCode = `
$ErrorActionPreference = 'Stop'
$cases = Get-Content -LiteralPath '${casesJsonFile.replace(/'/g, "''")}' -Raw | ConvertFrom-Json
$results = @()
foreach ($c in $cases) {
  $envContent = @(
    "PORT=3199",
    "PASSWORD_HASH=${PASSWORD_HASH}",
    "SESSION_SECRET=${SESSION_SECRET}",
    "DATA_DIR=${dataDir}",
    "STORAGE_ROOTS=ShareA|${shareA}"
  ) -join "\`r\`n"
  Set-Content -LiteralPath '${psTestEnv.replace(/'/g, "''")}' -Value $envContent -Encoding UTF8
  $ok = $false
  try {
    & '${psScriptPath.replace(/'/g, "''")}' -Add -Name $c.name -Path $c.targetPath -EnvFile '${psTestEnv.replace(/'/g, "''")}' -NoRestart *> $null
    if ($LASTEXITCODE -eq 0 -or $null -eq $LASTEXITCODE) {
      $ok = $true
    }
  } catch {
    $ok = $false
  }
  $results += [PSCustomObject]@{
    label = $c.label
    psValid = $ok
  }
}
$results | ConvertTo-Json -Compress
`;
    fs.writeFileSync(psHarnessFile, psHarnessCode, 'utf8');

    const rawPsOut = execFileSync(
      'powershell.exe',
      ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', psHarnessFile],
      { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }
    );
    const psResults = JSON.parse(rawPsOut.trim());
    const psResultList = Array.isArray(psResults) ? psResults : [psResults];

    for (const pr of psResultList) {
      const expected = parityCasesForPs.find((x) => x.label === pr.label).expectValid;
      assert.equal(
        pr.psValid,
        expected,
        `Parity mismatch in manage-shares.ps1 for case "${pr.label}": expected ${expected}, got ${pr.psValid}`
      );
    }
  });

  test('6. Safety, Dynamic Reload, Env History, Last-Share Protection, Canary Leak Check, and Folder Browser', async () => {
    const loginRes = await httpRequest(adminPort, 'POST', '/admin-api/login', {
      headers: { 'X-Vault-CSRF': '1' },
      body: { password: PASSWORD }
    });
    const cookie = extractCookies(loginRes.headers['set-cookie']);

    // 6a. Folder browser: lists drives when no path is given
    const drivesRes = await httpRequest(adminPort, 'GET', '/admin-api/browse', {
      headers: { Cookie: cookie }
    });
    assert.equal(drivesRes.status, 200);
    assert.ok(Array.isArray(drivesRes.json.entries), 'Drive browse must return entries array');
    assert.ok(drivesRes.json.entries.some((d) => /^C:\\$/i.test(d.path)), 'Drives list should include C:\\');

    // 6b. Folder browser on shareB: must return ONLY SubFolder1 (must NOT return secret-b-file.txt, and must hide Windows subfolder)
    const browseB = await httpRequest(
      adminPort,
      'GET',
      `/admin-api/browse?path=${encodeURIComponent(shareB)}`,
      { headers: { Cookie: cookie } }
    );
    assert.equal(browseB.status, 200);
    const entryNames = browseB.json.entries.map((e) => e.name);
    assert.ok(entryNames.includes('SubFolder1'), 'Browser must list SubFolder1');
    assert.ok(!entryNames.includes('secret-b-file.txt'), 'Browser must NEVER list files');
    assert.ok(!entryNames.includes('Windows'), 'Browser must hide forbidden system folder names like Windows');
    assert.ok(!browseB.raw.includes(CANARY_FILE_CONTENT), 'Canary file content must never appear in browse response');

    // 6c. Folder browser must refuse browsing inside C:\Windows or another user's profile
    const browseWin = await httpRequest(
      adminPort,
      'GET',
      `/admin-api/browse?path=${encodeURIComponent('C:\\Windows')}`,
      { headers: { Cookie: cookie } }
    );
    assert.equal(browseWin.status, 403, 'Browsing C:\\Windows must be denied with 403');

    // 6d. Refusing to remove the last remaining share (ShareA is currently the only share)
    const removeLastRes = await httpRequest(adminPort, 'POST', '/admin-api/shares/remove', {
      headers: { Cookie: cookie, 'X-Vault-CSRF': '1' },
      body: { name: 'ShareA', password: PASSWORD }
    });
    assert.equal(removeLastRes.status, 400, 'Must refuse removing the last remaining share');
    assert.equal(config.roots.size, 1);

    // 6e. Add ShareB dynamically and verify main server serves it immediately without restart
    const hashBBefore = sha256File(path.join(shareB, 'secret-b-file.txt'));
    const addB = await httpRequest(adminPort, 'POST', '/admin-api/shares/add', {
      headers: { Cookie: cookie, 'X-Vault-CSRF': '1' },
      body: { name: 'ShareB', path: shareB, password: PASSWORD }
    });
    assert.equal(addB.status, 200, `Expected 200 adding ShareB, got ${addB.status}: ${addB.raw}`);
    assert.equal( sha256File(path.join(shareB, 'secret-b-file.txt')), hashBBefore, 'Adding share must not modify files');
    assert.equal(sha256File(canaryFileA), canaryHashBefore, 'Canary file in ShareA must stay untouched');

    // Login to main server and check /api/roots and /api/search
    const mainLogin = await httpRequest(mainPort, 'POST', '/auth/login', {
      headers: { 'X-Vault-CSRF': '1' },
      body: { password: PASSWORD }
    });
    const mainCookie = extractCookies(mainLogin.headers['set-cookie']);

    const mainRoots = await httpRequest(mainPort, 'GET', '/api/roots', {
      headers: { Cookie: mainCookie }
    });
    assert.equal(mainRoots.status, 200);
    assert.ok(mainRoots.json.roots.some((r) => r.name === 'ShareB'), 'Main server /api/roots must immediately include ShareB');
    assert.equal(mainRoots.json.adminPort, adminPort, '/api/roots should include adminPort');

    // Wait briefly for async search index update and verify secret-b-file.txt is searchable
    await new Promise((r) => setTimeout(r, 150));
    const searchRes = await httpRequest(mainPort, 'GET', '/api/search?q=secret-b-file', {
      headers: { Cookie: mainCookie }
    });
    assert.equal(searchRes.status, 200);
    assert.ok(
      searchRes.json.results.some((item) => item.root === 'ShareB' && item.name === 'secret-b-file.txt'),
      'Search index must dynamically index newly added ShareB'
    );

    // 6f. Remove ShareB and verify files on disk are completely untouched and main server stops serving ShareB
    const remB = await httpRequest(adminPort, 'POST', '/admin-api/shares/remove', {
      headers: { Cookie: cookie, 'X-Vault-CSRF': '1' },
      body: { name: 'ShareB', password: PASSWORD }
    });
    assert.equal(remB.status, 200, 'Removing ShareB should succeed');
    assert.ok(fs.existsSync(path.join(shareB, 'secret-b-file.txt')), 'Removing share must never delete files');
    assert.equal(sha256File(path.join(shareB, 'secret-b-file.txt')), hashBBefore, 'Removing share must leave file hashes identical');

    const listRemoved = await httpRequest(mainPort, 'GET', '/api/files/list?root=ShareB', {
      headers: { Cookie: mainCookie }
    });
    assert.equal(listRemoved.status, 404, 'Removed share must no longer be accessible on main server');

    // 6g. Verify .env.bak was never touched and env-history keeps max 5 backups
    assert.equal(
      fs.readFileSync(envBakPath, 'utf8'),
      'ORIGINAL_ENV_BAK_DO_NOT_TOUCH',
      '.env.bak must never be modified'
    );
    const historyDir = path.join(dataDir, 'env-history');
    assert.ok(fs.existsSync(historyDir), 'DATA_DIR\\env-history must be created');

    // Perform 5 more add/remove cycles to test rotation cap of 5
    for (let i = 0; i < 3; i++) {
      await httpRequest(adminPort, 'POST', '/admin-api/shares/add', {
        headers: { Cookie: cookie, 'X-Vault-CSRF': '1' },
        body: { name: 'ShareB', path: shareB, password: PASSWORD }
      });
      await httpRequest(adminPort, 'POST', '/admin-api/shares/remove', {
        headers: { Cookie: cookie, 'X-Vault-CSRF': '1' },
        body: { name: 'ShareB', password: PASSWORD }
      });
    }
    const historyFiles = fs.readdirSync(historyDir);
    assert.ok(historyFiles.length <= 5 && historyFiles.length >= 1, `env-history must keep at most 5 backups, found ${historyFiles.length}`);

    // 6h. Verify no response or log leaked SESSION_SECRET or PASSWORD_HASH
    const allLogs = fs.readFileSync(path.join(dataDir, 'logs', 'audit.jsonl'), 'utf8');
    assert.ok(!allLogs.includes(SESSION_SECRET), 'Audit logs must never contain SESSION_SECRET');
    assert.ok(!allLogs.includes(PASSWORD_HASH), 'Audit logs must never contain PASSWORD_HASH');
    assert.ok(!allLogs.includes(PASSWORD), 'Audit logs must never contain plaintext password');
  });

  test('7. Concurrency: two simultaneous add requests serialize cleanly without corrupting .env', async () => {
    const loginRes = await httpRequest(adminPort, 'POST', '/admin-api/login', {
      headers: { 'X-Vault-CSRF': '1' },
      body: { password: PASSWORD }
    });
    const cookie = extractCookies(loginRes.headers['set-cookie']);

    // Fire two add requests concurrently for ShareC and ShareD
    const [resC, resD] = await Promise.all([
      httpRequest(adminPort, 'POST', '/admin-api/shares/add', {
        headers: { Cookie: cookie, 'X-Vault-CSRF': '1' },
        body: { name: 'ShareC', path: shareC, password: PASSWORD }
      }),
      httpRequest(adminPort, 'POST', '/admin-api/shares/add', {
        headers: { Cookie: cookie, 'X-Vault-CSRF': '1' },
        body: { name: 'ShareD', path: shareD, password: PASSWORD }
      })
    ]);

    assert.equal(resC.status, 200, `Concurrent add ShareC failed: ${resC.raw}`);
    assert.equal(resD.status, 200, `Concurrent add ShareD failed: ${resD.raw}`);

    // Both must be in config.roots and in .env
    assert.ok(config.roots.has('ShareC'), 'ShareC must be in config.roots');
    assert.ok(config.roots.has('ShareD'), 'ShareD must be in config.roots');

    const envRaw = fs.readFileSync(envPath, 'utf8');
    assert.ok(envRaw.includes('ShareA|'), '.env must preserve ShareA');
    assert.ok(envRaw.includes('ShareC|'), '.env must contain ShareC');
    assert.ok(envRaw.includes('ShareD|'), '.env must contain ShareD');
    assert.ok(envRaw.includes(`SESSION_SECRET=${SESSION_SECRET}`), '.env must preserve other keys intact');
  });
});
