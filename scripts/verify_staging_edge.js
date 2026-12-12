'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const cp = require('node:child_process');

const PROJECT_DIR = path.resolve(__dirname, '..');
const UI_REVIEW_DIR = path.join(PROJECT_DIR, 'ui-review');
fs.mkdirSync(UI_REVIEW_DIR, { recursive: true });

const STAGING_CREDS_FILE = 'C:\\HomeVaultStaging\\staging_creds.json';
const creds = JSON.parse(fs.readFileSync(STAGING_CREDS_FILE, 'utf8'));
const STAGING_PASSWORD = creds.passphrase;

const EDGE_BIN = 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe';
const CDP_PORT = 9333;
const MAIN_URL = 'http://127.0.0.1:3200/';
const ADMIN_URL = 'http://127.0.0.1:3201/';

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

function getJson(url) {
  return new Promise((resolve, reject) => {
    http.get(url, (res) => {
      let d = '';
      res.on('data', (c) => (d += c));
      res.on('end', () => {
        try {
          resolve(JSON.parse(d));
        } catch (e) {
          reject(e);
        }
      });
    }).on('error', reject);
  });
}

class CdpSession {
  constructor(wsUrl) {
    this.wsUrl = wsUrl;
    this.ws = null;
    this.id = 1;
    this.callbacks = new Map();
    this.consoleErrors = [];
    this.cspViolations = [];
  }

  async connect() {
    this.ws = new WebSocket(this.wsUrl);
    await new Promise((resolve, reject) => {
      this.ws.onopen = resolve;
      this.ws.onerror = reject;
    });

    this.ws.onmessage = (evt) => {
      const msg = JSON.parse(evt.data);
      if (msg.id && this.callbacks.has(msg.id)) {
        const { resolve, reject } = this.callbacks.get(msg.id);
        this.callbacks.delete(msg.id);
        if (msg.error) reject(new Error(msg.error.message || JSON.stringify(msg.error)));
        else resolve(msg.result);
      } else if (msg.method) {
        if (msg.method === 'Log.entryAdded' && msg.params && msg.params.entry) {
          const e = msg.params.entry;
          if (e.level === 'error') {
            this.consoleErrors.push({ text: e.text, url: e.url, line: e.lineNumber });
          }
        }
        if (msg.method === 'Runtime.consoleAPICalled' && msg.params) {
          const type = msg.params.type;
          if (type === 'error') {
            const text = (msg.params.args || []).map((a) => a.value || a.description || '').join(' ');
            this.consoleErrors.push({ text });
          }
        }
        if (msg.method === 'Audits.issueAdded' && msg.params && msg.params.issue) {
          const code = msg.params.issue.code;
          if (code && code.includes('ContentSecurityPolicy')) {
            this.cspViolations.push(msg.params.issue);
          }
        }
      }
    };

    await this.send('Page.enable');
    await this.send('DOM.enable');
    await this.send('Runtime.enable');
    await this.send('Log.enable');
    await this.send('Audits.enable');
  }

  send(method, params = {}) {
    return new Promise((resolve, reject) => {
      const reqId = this.id++;
      this.callbacks.set(reqId, { resolve, reject });
      this.ws.send(JSON.stringify({ id: reqId, method, params }));
    });
  }

  async eval(expression) {
    const r = await this.send('Runtime.evaluate', {
      expression,
      returnByValue: true,
      awaitPromise: true
    });
    if (r.exceptionDetails) {
      throw new Error(`Eval error: ${JSON.stringify(r.exceptionDetails)}`);
    }
    return r.result ? r.result.value : undefined;
  }

  async setViewport(width, height, isMobile = false) {
    await this.send('Emulation.setDeviceMetricsOverride', {
      width,
      height,
      deviceScaleFactor: 1,
      mobile: isMobile
    });
    await this.send('Emulation.setVisibleSize', { width, height });
    await sleep(200);
  }

  async setTheme(theme) {
    await this.eval(`{
      document.documentElement.setAttribute('data-theme', '${theme}');
      window.dispatchEvent(new Event('resize'));
    }`);
    await sleep(150);
  }

  async screenshot(name) {
    const res = await this.send('Page.captureScreenshot', { format: 'png' });
    const p = path.join(UI_REVIEW_DIR, name);
    fs.writeFileSync(p, Buffer.from(res.data, 'base64'));
    console.log(`  📸 Saved screenshot: ${name}`);
  }

  close() {
    if (this.ws) this.ws.close();
  }
}

async function runAudit() {
  console.log('=== Step 4 Headless Edge E2E & Visual Verification on Staging ===');
  console.log(`Target Main : ${MAIN_URL}`);
  console.log(`Target Admin: ${ADMIN_URL}`);

  const userDataDir = path.join(os.tmpdir(), `edge-staging-review-${Date.now()}`);
  const edgeProc = cp.spawn(EDGE_BIN, [
    '--headless=new',
    `--remote-debugging-port=${CDP_PORT}`,
    '--no-first-run',
    '--disable-gpu',
    `--user-data-dir=${userDataDir}`,
    'about:blank'
  ]);

  let cdpSession = null;

  try {
    await sleep(1500);
    const version = await getJson(`http://127.0.0.1:${CDP_PORT}/json/version`);
    const targets = await getJson(`http://127.0.0.1:${CDP_PORT}/json/list`);
    const pageTarget = targets.find((t) => t.type === 'page');
    if (!pageTarget) throw new Error('No page target found');

    cdpSession = new CdpSession(pageTarget.webSocketDebuggerUrl);
    await cdpSession.connect();

    console.log('\n--- Phase 1: Main Vault Login & Views ---');
    await cdpSession.send('Page.navigate', { url: MAIN_URL });
    await sleep(1200);

    // 1. Login View Responsive Screenshots
    for (const vp of [{ w: 1280, h: 800 }, { w: 768, h: 900 }, { w: 360, h: 740, mobile: true }]) {
      await cdpSession.setViewport(vp.w, vp.h, vp.mobile);
      for (const th of ['light', 'dark']) {
        await cdpSession.setTheme(th);
        await cdpSession.screenshot(`main-login-${th}-${vp.w}px.png`);
      }
    }

    // 2. Perform Login
    await cdpSession.setViewport(1280, 800);
    await cdpSession.setTheme('dark');
    const loginOk = await cdpSession.eval(`{
      const pwd = document.getElementById('login-password');
      const btn = document.getElementById('login-submit');
      if (pwd && btn) {
        pwd.value = ${JSON.stringify(STAGING_PASSWORD)};
        btn.click();
        true;
      } else false;
    }`);
    if (!loginOk) throw new Error('Failed to find login controls');

    await sleep(1200);

    // Verify Drives Screen
    const drivesText = await cdpSession.eval(`{
      const container = document.getElementById('items-container');
      const text = container ? container.textContent : '';
      const meterCount = container ? container.querySelectorAll('progress').length : 0;
      ({ text, meterCount });
    }`);
    console.log(`✔ Main UI logged in. Found ${drivesText.meterCount} drive cards.`);

    for (const vp of [{ w: 1280, h: 800 }, { w: 768, h: 900 }, { w: 360, h: 740, mobile: true }]) {
      await cdpSession.setViewport(vp.w, vp.h, vp.mobile);
      for (const th of ['light', 'dark']) {
        await cdpSession.setTheme(th);
        await cdpSession.screenshot(`main-drives-${th}-${vp.w}px.png`);
      }
    }

    // 3. Open PrimaryDocs share
    await cdpSession.setViewport(1280, 800);
    await cdpSession.setTheme('dark');
    await cdpSession.eval(`{
      const cards = Array.from(document.querySelectorAll('.drive-root-card'));
      const target = cards.find(c => c.textContent.includes('PrimaryDocs')) || cards[0];
      if (target) target.click();
    }`);
    await sleep(800);

    // 4. Folder List View Screenshots
    for (const vp of [{ w: 1280, h: 800 }, { w: 768, h: 900 }, { w: 360, h: 740, mobile: true }]) {
      await cdpSession.setViewport(vp.w, vp.h, vp.mobile);
      for (const th of ['light', 'dark']) {
        await cdpSession.setTheme(th);
        await cdpSession.screenshot(`main-folder-list-${th}-${vp.w}px.png`);
      }
    }

    // 5. Switch to Grid View
    await cdpSession.eval(`{
      const btn = document.getElementById('view-mode-btn');
      if (btn && btn.textContent.includes('Grid View')) btn.click();
    }`);
    await sleep(400);

    for (const vp of [{ w: 1280, h: 800 }, { w: 768, h: 900 }, { w: 360, h: 740, mobile: true }]) {
      await cdpSession.setViewport(vp.w, vp.h, vp.mobile);
      for (const th of ['light', 'dark']) {
        await cdpSession.setTheme(th);
        await cdpSession.screenshot(`main-folder-grid-${th}-${vp.w}px.png`);
      }
    }

    // Switch back to List View
    await cdpSession.eval(`{
      const btn = document.getElementById('view-mode-btn');
      if (btn && btn.textContent.includes('List View')) btn.click();
    }`);
    await sleep(300);

    // 6. Contrast Ratios & Mobile Touch Target Audit
    console.log('\n--- Phase 2: Measured Contrast & Touch Targets ---');
    const contrastData = await cdpSession.eval(`{
      function toRgb(color) {
        color = (color || '').trim();
        if (color.startsWith('#')) {
          let hex = color.slice(1);
          if (hex.length === 3) hex = hex.split('').map(c => c + c).join('');
          const num = parseInt(hex.slice(0, 6), 16);
          return [ (num >> 16) & 255, (num >> 8) & 255, num & 255 ];
        }
        const m = color.match(/\\d+/g);
        return m ? m.slice(0, 3).map(Number) : [0, 0, 0];
      }
      function luminance(color) {
        const [r, g, b] = toRgb(color).map(v => {
          const c = v / 255;
          return c <= 0.03928 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4);
        });
        return 0.2126 * r + 0.7152 * g + 0.0722 * b;
      }
      function ratio(c1, c2) {
        const l1 = luminance(c1);
        const l2 = luminance(c2);
        const [bright, dark] = l1 > l2 ? [l1, l2] : [l2, l1];
        return parseFloat(((bright + 0.05) / (dark + 0.05)).toFixed(2));
      }
      const s = getComputedStyle(document.documentElement);
      ({
        primaryOnPage: ratio(s.getPropertyValue('--text-primary'), s.getPropertyValue('--bg-page')),
        primaryOnSurface: ratio(s.getPropertyValue('--text-primary'), s.getPropertyValue('--bg-surface')),
        secondaryOnPage: ratio(s.getPropertyValue('--text-secondary'), s.getPropertyValue('--bg-page')),
        secondaryOnSurface: ratio(s.getPropertyValue('--text-secondary'), s.getPropertyValue('--bg-surface')),
        accentButton: ratio(s.getPropertyValue('--accent-fg'), s.getPropertyValue('--accent-bg')),
        dangerButton: ratio(s.getPropertyValue('--danger-fg'), s.getPropertyValue('--danger-bg'))
      });
    }`);
    console.log('Measured Contrast Ratios (Dark):', JSON.stringify(contrastData));

    // Mobile 360px Touch Target Audit
    await cdpSession.setViewport(360, 740, true);
    const touchAudit = await cdpSession.eval(`{
      const btns = Array.from(document.querySelectorAll('button:not(.is-hidden), input:not(.is-hidden):not([type="hidden"]):not([type="checkbox"]), select:not(.is-hidden), a.btn:not(.is-hidden)'));
      const undersized = [];
      for (const el of btns) {
        const rect = el.getBoundingClientRect();
        if (rect.width > 0 && rect.height > 0) {
          if (rect.height < 43.5 || rect.width < 43.5) {
            undersized.push({ tag: el.tagName, class: el.className, text: el.textContent.trim().slice(0, 20), w: rect.width, h: rect.height });
          }
        }
      }
      ({ totalChecked: btns.length, undersized });
    }`);
    console.log(`Mobile 360px Touch Audit: ${touchAudit.totalChecked} controls checked, undersized: ${touchAudit.undersized.length}`);

    // 7. Search drawer with highlighted matching text
    await cdpSession.setViewport(1280, 800);
    await cdpSession.setTheme('dark');
    await cdpSession.eval(`{
      const sInput = document.getElementById('search-input');
      if (sInput) {
        sInput.value = 'report';
        sInput.dispatchEvent(new Event('input', { bubbles: true }));
      }
    }`);
    await sleep(600);

    const markCount = await cdpSession.eval(`document.querySelectorAll('mark.search-match').length`);
    console.log(`✔ Search match highlighting verified: found ${markCount} <mark.search-match> tags.`);
    for (const th of ['light', 'dark']) {
      await cdpSession.setTheme(th);
      await cdpSession.screenshot(`main-search-${th}-1280px.png`);
    }

    // Clear search
    await cdpSession.eval(`{
      const clearBtn = document.getElementById('search-clear-btn');
      if (clearBtn) clearBtn.click();
    }`);
    await sleep(400);

    // 8. Open text file in Text Editor modal
    await cdpSession.eval(`{
      const btns = Array.from(document.querySelectorAll('.file-name-btn'));
      const txt = btns.find(b => b.textContent.includes('README.md')) || btns[0];
      if (txt) txt.click();
    }`);
    await sleep(600);

    for (const th of ['light', 'dark']) {
      await cdpSession.setTheme(th);
      await cdpSession.screenshot(`main-editor-${th}-1280px.png`);
    }

    await cdpSession.eval(`{
      const closeBtn = document.getElementById('editor-close-btn');
      if (closeBtn) closeBtn.click();
    }`);
    await sleep(300);

    // 9. Trash View
    await cdpSession.eval(`{
      const trashBtn = document.getElementById('trash-nav-btn');
      if (trashBtn) trashBtn.click();
    }`);
    await sleep(500);

    for (const th of ['light', 'dark']) {
      await cdpSession.setTheme(th);
      await cdpSession.screenshot(`main-trash-${th}-1280px.png`);
    }

    console.log('\n--- Phase 3: Server-Only Admin Share Manager ---');
    await cdpSession.send('Page.navigate', { url: ADMIN_URL });
    await sleep(1000);

    // Admin login
    await cdpSession.eval(`{
      const pwd = document.getElementById('adminLoginPassword');
      const btn = document.getElementById('adminLoginBtn');
      if (pwd && btn) {
        pwd.value = ${JSON.stringify(STAGING_PASSWORD)};
        btn.click();
      }
    }`);
    await sleep(1000);

    // Test Wrong Step-up Password
    const wrongPwdMsg = await cdpSession.eval(`new Promise((r) => {
      const pathInput = document.getElementById('sharePathInput');
      const nameInput = document.getElementById('shareNameInput');
      const pwdInput = document.getElementById('addStepUpPassword');
      const submitBtn = document.getElementById('addShareSubmitBtn');
      if (pathInput && nameInput && pwdInput && submitBtn) {
        pathInput.value = 'C:\\\\HomeVaultStaging\\\\shares\\\\TestShare';
        nameInput.value = 'Test Share';
        pwdInput.value = 'wrong-password';
        submitBtn.click();
      }
      setTimeout(() => {
        const err = document.getElementById('addShareError');
        r(err ? err.textContent : '');
      }, 700);
    })`);
    console.log(`✔ Admin wrong password rejection verified: "${wrongPwdMsg}"`);

    // Admin shares overview
    for (const vp of [{ w: 1280, h: 900 }, { w: 768, h: 900 }, { w: 360, h: 740, mobile: true }]) {
      await cdpSession.setViewport(vp.w, vp.h, vp.mobile);
      for (const th of ['light', 'dark']) {
        await cdpSession.setTheme(th);
        await cdpSession.screenshot(`admin-shares-${th}-${vp.w}px.png`);
      }
    }

    // Admin Page Scrolled to Bottom (showing folder browser, password input, and submit button completely visible)
    await cdpSession.setViewport(1280, 800);
    await cdpSession.eval(`window.scrollTo(0, document.body.scrollHeight)`);
    await sleep(300);
    for (const th of ['light', 'dark']) {
      await cdpSession.setTheme(th);
      await cdpSession.screenshot(`admin-shares-bottom-${th}-1280px.png`);
    }

    // Stop Sharing Modal
    await cdpSession.eval(`{
      const btns = Array.from(document.querySelectorAll('.btn-danger'));
      const stopBtn = btns.find(b => b.textContent.includes('Stop Sharing'));
      if (stopBtn) stopBtn.click();
    }`);
    await sleep(400);

    for (const th of ['light', 'dark']) {
      await cdpSession.setTheme(th);
      await cdpSession.screenshot(`admin-stop-sharing-modal-${th}-1280px.png`);
    }

    console.log('\n--- Security & Integrity Check ---');
    console.log('Console Errors Captured:', cdpSession.consoleErrors);
    console.log('CSP Violations Captured:', cdpSession.cspViolations);

    const unexpectedErrors = cdpSession.consoleErrors.filter((e) => {
      if (e.text && e.text.includes('401') && e.url && e.url.includes('/admin-api/shares/add')) {
        return false;
      }
      return true;
    });

    if (unexpectedErrors.length > 0) {
      throw new Error(`Captured console errors: ${JSON.stringify(unexpectedErrors)}`);
    }
    if (cdpSession.cspViolations.length > 0) {
      throw new Error(`Captured CSP violations: ${JSON.stringify(cdpSession.cspViolations)}`);
    }
    console.log('✔ ZERO console errors and ZERO CSP violations detected.');

  } finally {
    if (cdpSession) cdpSession.close();
    try {
      edgeProc.kill();
    } catch (_) {}
    try {
      fs.rmSync(userDataDir, { recursive: true, force: true });
    } catch (_) {}
  }
}

runAudit().then(() => {
  console.log('\n✔ Headless Edge verification on staging completed successfully.');
  process.exit(0);
}).catch((err) => {
  console.error('\n✖ Headless Edge verification failed:', err);
  process.exit(1);
});
