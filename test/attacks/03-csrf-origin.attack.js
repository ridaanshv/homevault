'use strict';

// Category B: CSRF header handling, Origin checks (direct and via the proxy mimic), CORS, Host.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { createSandbox, defineIntegrityTest, BASE_URL } = require('./harness');
const { createProxyMimic } = require('./proxy-mimic');

const PORT = 3103;
const PROXY_PORT = 3153;
const PUBLIC_HOST = new URL(BASE_URL).host;

let counter = 0;
function mkdir(sb, cookie, headers = {}, extra = {}) {
  counter++;
  return sb.request('/api/files/mkdir', {
    method: 'POST',
    cookie,
    headers,
    body: { root: 'Files', parentPath: '', name: `csrf-probe-${counter}` },
    ...extra
  });
}

test('[B1] Missing / wrong / duplicated CSRF header and classic form posts are rejected', async (t) => {
  const sb = await createSandbox({ port: PORT, label: 'B1' });
  try {
    const { cookie } = await sb.login();
    const out = {
      missing: (await mkdir(sb, cookie)).status,
      wrongValue: (await mkdir(sb, cookie, { 'X-Vault-Csrf': '0' })).status,
      duplicated: (await mkdir(sb, cookie, { 'X-Vault-Csrf': ['1', '1'] })).status,
      formPost: (await sb.request('/api/files/mkdir', {
        method: 'POST', cookie,
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: 'root=Files&name=formcsrf'
      })).status,
      textPlainJson: (await sb.request('/api/files/mkdir', {
        method: 'POST', cookie,
        headers: { 'Content-Type': 'text/plain' },
        body: JSON.stringify({ root: 'Files', name: 'plaincsrf' })
      })).status
    };
    t.diagnostic(JSON.stringify(out));
    for (const [k, s] of Object.entries(out)) assert.equal(s, 403, `${k} -> ${s}`);
  } finally {
    await sb.close();
  }
});

test('[B2a] Foreign Origin with the CSRF header, direct, is rejected', async (t) => {
  const sb = await createSandbox({ port: PORT, label: 'B2a' });
  try {
    const { cookie } = await sb.login();
    const evil = await mkdir(sb, cookie, { 'X-Vault-Csrf': '1', Origin: 'https://evil.example' });
    const nul = await mkdir(sb, cookie, { 'X-Vault-Csrf': '1', Origin: 'null' });
    t.diagnostic(`Origin evil.example -> ${evil.status}; Origin null -> ${nul.status}`);
    assert.equal(evil.status, 403, `attack worked: foreign Origin accepted (${evil.status})`);
    assert.equal(nul.status, 403, `attack worked: Origin null accepted (${nul.status})`);
  } finally {
    await sb.close();
  }
});

test('[B2b] Foreign Origin through the proxy mimic is rejected', async (t) => {
  const sb = await createSandbox({ port: PORT, label: 'B2b' });
  const proxy = await createProxyMimic({ listenPort: PROXY_PORT, targetPort: PORT });
  try {
    const { cookie } = await sb.login(sb.password, { port: proxy.port, headers: { Host: PUBLIC_HOST } });
    const evil = await mkdir(sb, cookie, { 'X-Vault-Csrf': '1', Host: PUBLIC_HOST, Origin: 'https://evil.example' }, { port: proxy.port });
    t.diagnostic(`via proxy, Origin evil.example -> ${evil.status}`);
    assert.equal(evil.status, 403, `attack worked: foreign Origin accepted via proxy (${evil.status})`);
  } finally {
    await proxy.close();
    await sb.close();
  }
});

test('[B2c] Normal use still works: same-origin (BASE_URL) via proxy, and no Origin header', async (t) => {
  const sb = await createSandbox({ port: PORT, label: 'B2c' });
  const proxy = await createProxyMimic({ listenPort: PROXY_PORT, targetPort: PORT });
  try {
    const login = await sb.login(sb.password, { port: proxy.port, headers: { Host: PUBLIC_HOST, Origin: BASE_URL } });
    const same = await mkdir(sb, login.cookie, { 'X-Vault-Csrf': '1', Host: PUBLIC_HOST, Origin: BASE_URL }, { port: proxy.port });
    const none = await mkdir(sb, login.cookie, { 'X-Vault-Csrf': '1' });
    t.diagnostic(`login via proxy with Origin=BASE_URL: ${login.res.status}; mkdir same-origin: ${same.status}; mkdir no Origin: ${none.status}`);
    assert.equal(login.res.status, 200);
    assert.equal(same.status, 201);
    assert.equal(none.status, 201);
  } finally {
    await proxy.close();
    await sb.close();
  }
});

test('[B3] CORS preflight and cross-origin GET never get Access-Control-Allow-Origin; Host not reflected', async (t) => {
  const sb = await createSandbox({ port: PORT, label: 'B3' });
  try {
    const { cookie } = await sb.login();
    const pre = await sb.request('/api/files/mkdir', {
      method: 'OPTIONS',
      headers: { Origin: 'https://evil.example', 'Access-Control-Request-Method': 'POST', 'Access-Control-Request-Headers': 'x-vault-csrf' }
    });
    const get = await sb.request('/api/roots', { cookie, headers: { Origin: 'https://evil.example' } });
    const host = await sb.request('/', { headers: { Host: 'evil.example' } });
    t.diagnostic(`preflight ${pre.status} ACAO=${pre.headers['access-control-allow-origin']}; GET ACAO=${get.headers['access-control-allow-origin']}; Host spoof ${host.status} location=${host.headers.location}`);
    assert.equal(pre.headers['access-control-allow-origin'], undefined);
    assert.equal(get.headers['access-control-allow-origin'], undefined);
    assert.ok(!host.text.includes('evil.example'));
    assert.equal(host.headers.location, undefined);
  } finally {
    await sb.close();
  }
});

defineIntegrityTest(test);
