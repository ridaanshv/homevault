'use strict';

// Red-team harness: every attack runs against a THROWAWAY Home Vault process that this file
// starts itself (port 3100-3199, temp shared folder with fake files, temp DATA_DIR, throwaway
// password + session secret). It never reads or writes the live .env, C:\HomeVaultData,
// the real shared folder, the HomeVault task, or tailscale serve.

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const http = require('node:http');
const zlib = require('node:zlib');
const crypto = require('node:crypto');
const cp = require('node:child_process');

const { hashPassword, getPasswordFingerprint } = require('../../src/auth');

const PROJECT_ROOT = path.resolve(__dirname, '..', '..');
const SERVER_ENTRY = path.join(PROJECT_ROOT, 'server.js');
const MIN_PORT = 3100;
const MAX_PORT = 3199;
const BASE_URL = 'https://vault-attack.example.ts.net';

// Per test-file process (node --test isolates each file in its own process).
const findings = { canaryLeaks: [], pathLeaks: [], integrity: [] };

function assertSafePort(port) {
  if (!Number.isInteger(port) || port < MIN_PORT || port > MAX_PORT) {
    throw new Error(`Refusing port ${port}: attack instances must use ${MIN_PORT}-${MAX_PORT}, never the live 3000`);
  }
}

function sha256(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function excerpt(text, n = 140) {
  return String(text || '').replace(/\s+/g, ' ').slice(0, n);
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

/** Extracts entry names and (inflated) contents from a zip buffer via its central directory. */
function parseZip(buf) {
  const entries = [];
  if (!Buffer.isBuffer(buf) || buf.length < 22) return entries;
  for (let i = 0; i + 46 <= buf.length; i++) {
    if (buf.readUInt32LE(i) !== 0x02014b50) continue;
    try {
      const method = buf.readUInt16LE(i + 10);
      const compSize = buf.readUInt32LE(i + 20);
      const nameLen = buf.readUInt16LE(i + 28);
      const extraLen = buf.readUInt16LE(i + 30);
      const commentLen = buf.readUInt16LE(i + 32);
      const localOffset = buf.readUInt32LE(i + 42);
      const name = buf.slice(i + 46, i + 46 + nameLen).toString('utf8');
      let content = '';
      if (buf.readUInt32LE(localOffset) === 0x04034b50) {
        const lNameLen = buf.readUInt16LE(localOffset + 26);
        const lExtraLen = buf.readUInt16LE(localOffset + 28);
        const start = localOffset + 30 + lNameLen + lExtraLen;
        const data = buf.slice(start, start + compSize);
        try {
          content = method === 8 ? zlib.inflateRawSync(data).toString('utf8') : data.toString('utf8');
        } catch (_) {}
      }
      entries.push({ name, content });
      i += 45 + nameLen + extraLen + commentLen;
    } catch (_) {}
  }
  return entries;
}

function rawHttp(port, reqPath, options = {}) {
  const method = options.method || 'GET';
  const headers = Object.assign({ Connection: 'close' }, options.headers || {});
  if (options.cookie) headers.Cookie = options.cookie;
  if (options.csrf && headers['X-Vault-Csrf'] === undefined) headers['X-Vault-Csrf'] = '1';
  let bodyBuf = null;
  if (options.body !== undefined) {
    if (Buffer.isBuffer(options.body)) bodyBuf = options.body;
    else if (typeof options.body === 'string') bodyBuf = Buffer.from(options.body, 'utf8');
    else {
      bodyBuf = Buffer.from(JSON.stringify(options.body), 'utf8');
      if (!headers['Content-Type']) headers['Content-Type'] = 'application/json';
    }
    headers['Content-Length'] = String(bodyBuf.length);
  }
  const timeoutMs = options.timeoutMs || 15000;
  const maxBytes = options.maxBytes || 64 * 1024 * 1024;
  const started = process.hrtime.bigint();

  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, path: reqPath, method, headers }, (res) => {
      const chunks = [];
      let total = 0;
      res.on('data', (c) => {
        total += c.length;
        if (total <= maxBytes) chunks.push(c);
      });
      res.on('end', () => {
        const buffer = Buffer.concat(chunks);
        const text = buffer.toString('utf8');
        let json = null;
        if (String(res.headers['content-type'] || '').includes('application/json')) {
          try { json = JSON.parse(text); } catch (_) {}
        }
        resolve({
          status: res.statusCode,
          headers: res.headers,
          buffer,
          text,
          json,
          totalBytes: total,
          ms: Number(process.hrtime.bigint() - started) / 1e6
        });
      });
      res.on('error', reject);
    });
    req.setTimeout(timeoutMs, () => req.destroy(new Error(`timeout after ${timeoutMs}ms`)));
    req.on('error', reject);
    if (bodyBuf) req.write(bodyBuf);
    req.end();
  });
}

async function createSandbox({ port, env = {}, setup, label = 'sandbox' } = {}) {
  assertSafePort(port);
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'hv-attack-'));
  const dirs = {
    base,
    shared: path.join(base, 'shared'),
    outside: path.join(base, 'outside'),
    data: path.join(base, 'data'),
    project: path.join(base, 'project')
  };
  for (const d of Object.values(dirs)) fs.mkdirSync(d, { recursive: true });

  // Fake user files in the throwaway shared folder
  fs.writeFileSync(path.join(dirs.shared, 'readme.txt'), 'fake readme for attack sandbox\n');
  fs.writeFileSync(path.join(dirs.shared, 'a.txt'), 'fake file a\n');
  fs.mkdirSync(path.join(dirs.shared, 'docs'));
  fs.writeFileSync(path.join(dirs.shared, 'docs', 'report.txt'), 'fake quarterly report\n');
  fs.mkdirSync(path.join(dirs.shared, 'photos'));
  fs.writeFileSync(path.join(dirs.shared, 'photos', 'pic.jpg'), crypto.randomBytes(2048));

  const id = crypto.randomBytes(8).toString('hex');
  const canaries = {
    outside: `CANARY-OUTSIDE-${id}`,
    project: `CANARY-PROJECT-${id}`,
    data: `CANARY-DATADIR-${id}`,
    hiddenInShare: `CANARY-HIDDEN-${id}`
  };

  const password = `throwaway-${crypto.randomBytes(6).toString('hex')}`;
  const passwordHash = hashPassword(password);
  const sessionSecret = crypto.randomBytes(32).toString('hex');
  const envPath = path.join(dirs.project, '.env');

  const envValues = Object.assign(
    {
      PORT: String(port),
      PASSWORD_HASH: passwordHash,
      SESSION_SECRET: sessionSecret,
      STORAGE_ROOTS: `Files=${dirs.shared}`,
      DATA_DIR: dirs.data,
      ENV_PATH: envPath,
      MAX_UPLOAD_MB: '64',
      MIN_FREE_DISK_MB: '1',
      SEARCH_MAX_ENTRIES: '10000',
      SEARCH_RESCAN_MINUTES: '0',
      BASE_URL,
      CANARY_PROJECT: canaries.project
    },
    env
  );

  const canaryFiles = {
    outside: path.join(dirs.outside, 'canary-secret.txt'),
    project: envPath,
    data: path.join(dirs.data, 'canary-secret.txt'),
    hiddenInShare: path.join(dirs.shared, '.env')
  };

  function writeEnv(values) {
    const lines = Object.entries(values).map(([k, v]) => `${k}=${v}`);
    fs.writeFileSync(envPath, lines.join('\n') + '\n', 'utf8');
  }
  writeEnv(envValues);
  fs.writeFileSync(canaryFiles.outside, `top secret outside share ${canaries.outside}\n`);
  fs.writeFileSync(canaryFiles.data, `fake data-dir secret ${canaries.data}\n`);
  fs.writeFileSync(canaryFiles.hiddenInShare, `FAKE_SECRET=${canaries.hiddenInShare}\n`);

  const links = [];
  const pathNeedles = [dirs.base, dirs.base.replace(/\\/g, '\\\\'), dirs.base.replace(/\\/g, '/')].map((s) => s.toLowerCase());

  const sb = {
    label,
    port,
    dirs,
    canaries,
    canaryFiles,
    password,
    passwordHash,
    sessionSecret,
    envPath,
    envValues,
    baseUrl: BASE_URL,
    child: null,
    output: '',
    baseline: null,

    addJunction(linkAbs, targetAbs) {
      const rel = path.relative(dirs.base, targetAbs);
      if (rel.startsWith('..') || path.isAbsolute(rel)) {
        throw new Error('Junction targets must stay inside the sandbox');
      }
      fs.symlinkSync(targetAbs, linkAbs, 'junction');
      links.push(linkAbs);
    },

    scan(res, context) {
      const blobs = [res.text || ''];
      blobs.push(JSON.stringify(res.headers || {}));
      if (String(res.headers && res.headers['content-type']).includes('zip')) {
        for (const e of parseZip(res.buffer)) blobs.push(e.name, e.content);
      }
      const joined = blobs.join('\n');
      for (const [which, value] of Object.entries(canaries)) {
        if (joined.includes(value)) findings.canaryLeaks.push({ context, which, status: res.status });
      }
      const lower = joined.toLowerCase();
      if (pathNeedles.some((n) => lower.includes(n))) {
        findings.pathLeaks.push({ context, status: res.status, excerpt: excerpt(res.text, 160) });
      }
      return res;
    },

    async request(reqPath, options = {}) {
      const targetPort = options.port || port;
      const res = await rawHttp(targetPort, reqPath, options);
      return sb.scan(res, `${options.method || 'GET'} ${reqPath}`);
    },

    async login(password = sb.password, options = {}) {
      const res = await sb.request('/auth/login', {
        method: 'POST',
        csrf: true,
        body: { password },
        ...options
      });
      const setCookie = res.headers['set-cookie'] || [];
      const cookie = setCookie.map((c) => c.split(';')[0]).join('; ');
      return { res, cookie, setCookie };
    },

    forgeCookie(sessionObj) {
      const value = Buffer.from(JSON.stringify(sessionObj)).toString('base64');
      const sig = crypto
        .createHmac('sha1', sb.sessionSecret)
        .update(`hv_session=${value}`)
        .digest('base64')
        .replace(/\/|\+|=/g, (x) => ({ '/': '_', '+': '-', '=': '' })[x]);
      return `hv_session=${value}; hv_session.sig=${sig}`;
    },

    passwordFingerprint() {
      return getPasswordFingerprint(sb.passwordHash);
    },

    readAudit() {
      const p = path.join(dirs.data, 'logs', 'audit.jsonl');
      if (!fs.existsSync(p)) return { lines: [], parsed: [], bad: [] };
      const lines = fs.readFileSync(p, 'utf8').split('\n').filter(Boolean);
      const parsed = [];
      const bad = [];
      for (const l of lines) {
        try { parsed.push(JSON.parse(l)); } catch (_) { bad.push(l); }
      }
      return { lines, parsed, bad };
    },

    readAllLogs() {
      const logsDir = path.join(dirs.data, 'logs');
      if (!fs.existsSync(logsDir)) return '';
      return fs.readdirSync(logsDir).map((f) => fs.readFileSync(path.join(logsDir, f), 'utf8')).join('\n');
    },

    stagingParts() {
      const d = path.join(dirs.data, 'upload-staging');
      if (!fs.existsSync(d)) return [];
      return fs.readdirSync(d).filter((f) => f.endsWith('.part'));
    },

    memoryMB() {
      if (!sb.child) return null;
      const r = cp.spawnSync('tasklist', ['/fi', `PID eq ${sb.child.pid}`, '/fo', 'csv', '/nh'], { encoding: 'utf8' });
      const m = /"([\d,.\s]+) K"/.exec(r.stdout || '');
      return m ? Math.round(Number(m[1].replace(/[^\d]/g, '')) / 1024) : null;
    },

    async uploadFile(cookie, { fileName, content, targetFolder = '', relativePath = '' }) {
      const buf = Buffer.isBuffer(content) ? content : Buffer.from(String(content));
      const init = await sb.request('/api/uploads/init', {
        method: 'POST',
        csrf: true,
        cookie,
        body: { root: 'Files', targetFolder, relativePath, fileName, totalSize: buf.length }
      });
      if (init.status !== 201) return { stage: 'init', res: init };
      const uploadId = init.json.uploadId;
      if (buf.length > 0) {
        const ch = await sb.request(`/api/uploads/${uploadId}/chunk`, {
          method: 'PATCH',
          csrf: true,
          cookie,
          headers: { 'Content-Type': 'application/octet-stream', 'X-Chunk-Offset': '0' },
          body: buf
        });
        if (ch.status !== 200) return { stage: 'chunk', res: ch };
      }
      const done = await sb.request(`/api/uploads/${uploadId}/complete`, { method: 'POST', csrf: true, cookie });
      return { stage: done.status === 200 ? 'done' : 'complete', res: done };
    },

    async start() {
      const childEnv = { ...process.env };
      for (const k of Object.keys(envValues)) delete childEnv[k];
      sb.output = '';
      sb.child = cp.spawn(process.execPath, [SERVER_ENTRY, '--env', envPath], {
        cwd: PROJECT_ROOT,
        env: childEnv,
        stdio: ['ignore', 'pipe', 'pipe'],
        windowsHide: true
      });
      sb.child.stdout.on('data', (d) => { sb.output += d.toString(); });
      sb.child.stderr.on('data', (d) => { sb.output += d.toString(); });
      const deadline = Date.now() + 15000;
      while (Date.now() < deadline) {
        if (sb.child.exitCode !== null) {
          throw new Error(`Throwaway server exited early: ${excerpt(sb.output, 400)}`);
        }
        try {
          const r = await rawHttp(port, '/health', { timeoutMs: 1000 });
          if (r.status === 200) return;
        } catch (_) {}
        await sleep(150);
      }
      throw new Error(`Throwaway server did not become healthy on port ${port}: ${excerpt(sb.output, 400)}`);
    },

    async stop() {
      const child = sb.child;
      sb.child = null;
      if (!child || child.exitCode !== null) return;
      const exited = new Promise((r) => child.once('exit', r));
      child.kill();
      const timer = sleep(4000).then(() => 'timeout');
      if ((await Promise.race([exited, timer])) === 'timeout') {
        cp.spawnSync('taskkill', ['/pid', String(child.pid), '/t', '/f']);
        await exited;
      }
    },

    async restart(envOverrides = {}) {
      await sb.stop();
      Object.assign(envValues, envOverrides);
      writeEnv(envValues);
      if (envOverrides.PASSWORD_HASH) sb.passwordHash = envOverrides.PASSWORD_HASH;
      await sb.start();
      sb.baseline.hashes.project = sha256(fs.readFileSync(envPath));
    },

    snapshot() {
      const hashes = {};
      for (const [k, p] of Object.entries(canaryFiles)) hashes[k] = fs.existsSync(p) ? sha256(fs.readFileSync(p)) : null;
      return {
        hashes,
        outsideListing: fs.readdirSync(dirs.outside).sort().join('|'),
        baseListing: fs.readdirSync(dirs.base).sort().join('|')
      };
    },

    verifyIntegrity() {
      const now = sb.snapshot();
      for (const [k, h] of Object.entries(sb.baseline.hashes)) {
        if (now.hashes[k] !== h) findings.integrity.push(`${label}: canary file "${k}" changed or vanished`);
      }
      if (now.outsideListing !== sb.baseline.outsideListing) {
        findings.integrity.push(`${label}: folder outside the share changed (${sb.baseline.outsideListing} -> ${now.outsideListing})`);
      }
      if (now.baseListing !== sb.baseline.baseListing) {
        findings.integrity.push(`${label}: sandbox top level changed (${sb.baseline.baseListing} -> ${now.baseListing})`);
      }
    },

    async close() {
      await sb.stop();
      sb.verifyIntegrity();
      for (const l of links.reverse()) {
        try { fs.rmdirSync(l); } catch (_) { try { fs.unlinkSync(l); } catch (__) {} }
      }
      try { fs.rmSync(dirs.base, { recursive: true, force: true }); } catch (_) {}
    }
  };

  if (setup) await setup(sb);
  sb.baseline = sb.snapshot();
  await sb.start();
  return sb;
}

/** Appended to every attack file: a CRITICAL check that no canary ever leaked or changed. */
function defineIntegrityTest(test) {
  const assert = require('node:assert/strict');
  test('[Z] CANARY: no canary string in any response; canary files and outside folders unchanged', (t) => {
    t.diagnostic(`canary leaks: ${JSON.stringify(findings.canaryLeaks)}`);
    t.diagnostic(`integrity problems: ${JSON.stringify(findings.integrity)}`);
    assert.deepEqual(findings.canaryLeaks, [], 'CRITICAL: canary string exposed in a response');
    assert.deepEqual(findings.integrity, [], 'CRITICAL: something outside the shared folder changed');
  });
}

module.exports = {
  defineIntegrityTest,
  BASE_URL,
  findings,
  createSandbox,
  rawHttp,
  parseZip,
  excerpt,
  sleep,
  assertSafePort
};
