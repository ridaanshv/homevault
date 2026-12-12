'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');
const os = require('node:os');
const crypto = require('node:crypto');

// Support overriding the target project root via HV_TEST_ROOT for isolated mutation testing on temp copies
const ROOT_DIR = process.env.HV_TEST_ROOT
  ? path.resolve(process.env.HV_TEST_ROOT)
  : path.resolve(__dirname, '..');

const { createApp } = require(path.join(ROOT_DIR, 'src', 'app'));
const { createAdminServer } = require(path.join(ROOT_DIR, 'src', 'admin'));
const { hashPassword } = require(path.join(ROOT_DIR, 'src', 'auth'));

const PUBLIC_DIR = path.join(ROOT_DIR, 'public');
const ADMIN_PUBLIC_DIR = path.join(ROOT_DIR, 'admin-public');

// Fixed pre-UI baseline CSP strings recorded directly from the pre-UI codebase:
// - EXPECTED_MAIN_CSP: recorded from [E1] attack test output and src/app.js lines 142-159
// - EXPECTED_ADMIN_CSP: recorded from test/admin.test.js and src/admin.js lines 62-75
const EXPECTED_MAIN_CSP =
  "default-src 'self';script-src 'self';style-src 'self';img-src 'self' blob: data:;media-src 'self' blob:;frame-src 'self';object-src 'none';frame-ancestors 'self';connect-src 'self';worker-src 'self';manifest-src 'self';base-uri 'self';form-action 'self'";

const EXPECTED_ADMIN_CSP =
  "default-src 'self';script-src 'self';style-src 'self';img-src 'self' data:;object-src 'none';frame-ancestors 'none';connect-src 'self';base-uri 'self';form-action 'self'";

function getAllFrontendFiles() {
  const list = [];
  for (const dir of [PUBLIC_DIR, ADMIN_PUBLIC_DIR]) {
    if (!fs.existsSync(dir)) continue;
    for (const f of fs.readdirSync(dir)) {
      const full = path.join(dir, f);
      if (fs.statSync(full).isFile()) {
        list.push({ dir, dirName: path.basename(dir), file: f, path: full });
      }
    }
  }
  return list;
}

function getLineNumber(content, index) {
  return content.slice(0, index).split('\n').length;
}

test('UI Guard Suite: Security, CSP, and Frontend Integrity', async (t) => {
  const allFiles = getAllFrontendFiles();

  await t.test('1. No external URLs, third-party origins, CSS remote url(), or remote <link> in frontend files', () => {
    const violations = [];

    // 1a. General http://, https://, or protocol-relative // URLs
    const urlRegex = /(?:https?:)?\/\/[a-zA-Z0-9.-]+(?::\d+)?[^\s"'<>`)]*/g;

    for (const item of allFiles) {
      if (/\.(png|ico|woff2?|ttf)$/i.test(item.file)) continue;
      const content = fs.readFileSync(item.path, 'utf8');

      let m;
      while ((m = urlRegex.exec(content)) !== null) {
        const url = m[0];
        // Ignore JS single-line comments like // comment where no domain dot exists
        if (url.startsWith('//') && !/^\/\/[a-zA-Z0-9-]+\.[a-zA-Z0-9.-]+/.test(url)) {
          continue;
        }
        // Standard W3C SVG namespace string is not a network fetch
        if (url === 'http://www.w3.org/2000/svg') continue;
        // Loopback inter-listener navigation links (127.0.0.1 / localhost)
        if (/^https?:\/\/(127\.0\.0\.1|localhost)(:(?:\d+|\$\{[^}]+\}))?(\/|$)/.test(url)) continue;

        const line = getLineNumber(content, m.index);
        violations.push(`${item.dirName}/${item.file}:${line} found external URL "${url}"`);
      }

      // 1b. CSS url(...) checks
      if (item.file.endsWith('.css')) {
        const cssUrlRegex = /url\(\s*(['"]?)(.*?)\1\s*\)/gi;
        while ((m = cssUrlRegex.exec(content)) !== null) {
          const target = m[2].trim();
          if (/^(https?:|\/\/|data:text\/html|javascript:)/i.test(target)) {
            const line = getLineNumber(content, m.index);
            violations.push(`${item.dirName}/${item.file}:${line} forbidden CSS url("${target}")`);
          }
        }
      }

      // 1c. HTML <link>, <script src>, <img src>, <use href> external checks
      if (item.file.endsWith('.html')) {
        const attrUrlRegex = /\b(?:href|src|xlink:href)\s*=\s*["']([^"']+)["']/gi;
        while ((m = attrUrlRegex.exec(content)) !== null) {
          const val = m[1].trim();
          if (/^(https?:)?\/\//i.test(val) && !/^https?:\/\/(127\.0\.0\.1|localhost)(:\d+)?(\/|$)/.test(val)) {
            const line = getLineNumber(content, m.index);
            violations.push(`${item.dirName}/${item.file}:${line} external resource attribute "${m[0]}"`);
          }
        }
      }
    }

    assert.deepEqual(violations, [], `Forbidden external URLs found:\n${violations.join('\n')}`);
  });

  await t.test('2. No inline scripts, inline styles, or on*= event handlers', () => {
    const violations = [];

    for (const item of allFiles) {
      if (/\.(png|ico|woff2?|ttf)$/i.test(item.file)) continue;
      const content = fs.readFileSync(item.path, 'utf8');

      // Check inline style="..." attributes in HTML and JS templates
      const styleRegex = /\bstyle\s*=\s*["'][^"']*["']/gi;
      let m;
      while ((m = styleRegex.exec(content)) !== null) {
        const line = getLineNumber(content, m.index);
        violations.push(`${item.dirName}/${item.file}:${line} inline style attribute '${m[0]}'`);
      }

      // Check inline on*= event handlers in HTML
      if (item.file.endsWith('.html')) {
        const onRegex = /\bon[a-z]+\s*=\s*(?:["'][^"']*["']|[^\s>]+)/gi;
        while ((m = onRegex.exec(content)) !== null) {
          const line = getLineNumber(content, m.index);
          violations.push(`${item.dirName}/${item.file}:${line} inline event handler '${m[0]}'`);
        }

        // Check inline <script> in HTML (any <script> without src= or with body content)
        const scriptRegex = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
        while ((m = scriptRegex.exec(content)) !== null) {
          const attrs = m[1];
          const body = m[2].trim();
          if (!/\bsrc\s*=\s*["'][^"']+["']/i.test(attrs) || body.length > 0) {
            const line = getLineNumber(content, m.index);
            violations.push(`${item.dirName}/${item.file}:${line} inline <script> tag`);
          }
        }
      }
    }

    assert.deepEqual(violations, [], `Forbidden inline scripts/styles/handlers found:\n${violations.join('\n')}`);
  });

  await t.test('3. No innerHTML, outerHTML, insertAdjacentHTML, document.write, or eval in frontend files', () => {
    const sinks = ['innerHTML', 'outerHTML', 'insertAdjacentHTML', 'document.write', 'eval'];
    const violations = [];

    for (const item of allFiles) {
      if (!item.file.endsWith('.js') && !item.file.endsWith('.html')) continue;
      const content = fs.readFileSync(item.path, 'utf8');
      for (const sink of sinks) {
        const escaped = sink.replace('.', '\\.');
        const regex = new RegExp(`\\b${escaped}\\b`, 'g');
        let m;
        while ((m = regex.exec(content)) !== null) {
          const line = getLineNumber(content, m.index);
          violations.push(`${item.dirName}/${item.file}:${line} uses forbidden sink "${sink}"`);
        }
      }
    }

    assert.deepEqual(violations, [], `Forbidden DOM injection sinks found:\n${violations.join('\n')}`);
  });

  await t.test('4. No mock data, Stitch placeholders, or "Relic" strings in frontend files', () => {
    const forbiddenStrings = [
      'Relic',
      'Epsilon-4',
      'Photography Archive',
      'Client Deliverables',
      'Financial Records',
      'Raw_Exports',
      '2023_Projects',
      'John',
      'aida-public',
      'lh3.googleusercontent.com',
      'cdn.tailwindcss.com',
      'fonts.googleapis.com',
      'fonts.gstatic.com'
    ];
    const violations = [];

    for (const item of allFiles) {
      if (/\.(png|ico|woff2?|ttf)$/i.test(item.file)) continue;
      const content = fs.readFileSync(item.path, 'utf8');
      for (const str of forbiddenStrings) {
        const idx = content.toLowerCase().indexOf(str.toLowerCase());
        if (idx !== -1) {
          const line = getLineNumber(content, idx);
          violations.push(`${item.dirName}/${item.file}:${line} contains forbidden mock string "${str}"`);
        }
      }
    }

    assert.deepEqual(violations, [], `Mock/Stitch placeholder strings found:\n${violations.join('\n')}`);
  });

  await t.test('5. CSP headers byte-for-byte equal to pre-UI fixed constants on both main and admin listeners', async () => {
    const tempBase = fs.mkdtempSync(path.join(os.tmpdir(), 'hv-uiguard-'));
    const tempShare = path.join(tempBase, 'Share');
    const tempData = path.join(tempBase, 'Data');
    fs.mkdirSync(tempShare, { recursive: true });
    fs.mkdirSync(tempData, { recursive: true });

    const passwordHash = hashPassword('test-password-123');
    const sessionSecret = crypto.randomBytes(32).toString('hex');

    const testConfig = {
      port: 0,
      adminPort: 0,
      adminEnabled: true,
      host: '127.0.0.1',
      passwordHash,
      sessionSecret,
      roots: new Map([
        ['Share', {
          name: 'Share',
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
    const adminBundle = createAdminServer(testConfig, {
      logger: appInstance.logger,
      searchIndex: appInstance.searchIndex
    });

    const mainServer = http.createServer(appInstance.app);
    const adminServer = adminBundle.server;

    await new Promise((res) => mainServer.listen(0, '127.0.0.1', res));
    await new Promise((res) => adminServer.listen(0, '127.0.0.1', res));

    const mainPort = mainServer.address().port;
    const adminPort = adminServer.address().port;

    try {
      // 1. Check Main Server CSP byte-for-byte against EXPECTED_MAIN_CSP
      const mainRes = await new Promise((res, rej) => {
        http.get(`http://127.0.0.1:${mainPort}/`, (r) => {
          r.resume();
          res({ headers: r.headers });
        }).on('error', rej);
      });

      const mainCsp = mainRes.headers['content-security-policy'];
      assert.equal(
        mainCsp,
        EXPECTED_MAIN_CSP,
        `Main listener CSP diverged from pre-UI constant!\nExpected: ${EXPECTED_MAIN_CSP}\nActual:   ${mainCsp}`
      );

      // 2. Check Admin Server CSP byte-for-byte against EXPECTED_ADMIN_CSP
      const adminRes = await new Promise((res, rej) => {
        http.get(`http://127.0.0.1:${adminPort}/`, (r) => {
          r.resume();
          res({ headers: r.headers });
        }).on('error', rej);
      });

      const adminCsp = adminRes.headers['content-security-policy'];
      assert.equal(
        adminCsp,
        EXPECTED_ADMIN_CSP,
        `Admin listener CSP diverged from pre-UI constant!\nExpected: ${EXPECTED_ADMIN_CSP}\nActual:   ${adminCsp}`
      );
    } finally {
      appInstance.closeResources();
      adminBundle.close();
      await new Promise(r => mainServer.close(r));
      await new Promise(r => adminServer.close(r));
      try {
        fs.rmSync(tempBase, { recursive: true, force: true });
      } catch (e) {}
    }
  });

  await t.test('6. Static asset delivery: icons, styles, scripts, and HTML serve 200 locally', async () => {
    const tempBase = fs.mkdtempSync(path.join(os.tmpdir(), 'hv-assets-'));
    const tempShare = path.join(tempBase, 'Share');
    const tempData = path.join(tempBase, 'Data');
    fs.mkdirSync(tempShare, { recursive: true });
    fs.mkdirSync(tempData, { recursive: true });

    const passwordHash = hashPassword('test-password-123');
    const sessionSecret = crypto.randomBytes(32).toString('hex');

    const testConfig = {
      port: 0,
      adminPort: 0,
      adminEnabled: true,
      host: '127.0.0.1',
      passwordHash,
      sessionSecret,
      roots: new Map([
        ['Share', {
          name: 'Share',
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
    const adminBundle = createAdminServer(testConfig, {
      logger: appInstance.logger,
      searchIndex: appInstance.searchIndex
    });
    const mainServer = http.createServer(appInstance.app);
    const adminServer = adminBundle.server;
    await new Promise((res) => mainServer.listen(0, '127.0.0.1', res));
    await new Promise((res) => adminServer.listen(0, '127.0.0.1', res));
    const mainPort = mainServer.address().port;
    const adminPort = adminServer.address().port;

    try {
      const mainAssets = ['/', '/index.html', '/styles.css', '/app.js', '/icon-192.png', '/favicon.png', '/manifest.json'];
      for (const asset of mainAssets) {
        const res = await new Promise((resolve, reject) => {
          http.get(`http://127.0.0.1:${mainPort}${asset}`, (r) => {
            r.resume();
            resolve({ status: r.statusCode, headers: r.headers });
          }).on('error', reject);
        });
        assert.equal(res.status, 200, `Main asset ${asset} must return status 200`);
      }

      const adminAssets = ['/', '/admin.js', '/styles.css', '/icon-192.png', '/favicon.png'];
      for (const asset of adminAssets) {
        const res = await new Promise((resolve, reject) => {
          http.get(`http://127.0.0.1:${adminPort}${asset}`, (r) => {
            r.resume();
            resolve({ status: r.statusCode, headers: r.headers });
          }).on('error', reject);
        });
        assert.equal(res.status, 200, `Admin asset ${asset} must return status 200`);
      }
    } finally {
      appInstance.closeResources();
      adminBundle.close();
      await new Promise(r => mainServer.close(r));
      await new Promise(r => adminServer.close(r));
      try {
        fs.rmSync(tempBase, { recursive: true, force: true });
      } catch (e) {}
    }
  });
});
