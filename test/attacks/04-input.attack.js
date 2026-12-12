'use strict';

// Category D/E: JSON shape attacks, array query params, prototype pollution, nesting, size,
// method override, RTLO / zero-width names, XSS-ish names, CSP, Content-Disposition.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { createSandbox, defineIntegrityTest } = require('./harness');

const PORT = 3104;

test('[E3a] null / non-object items in JSON bodies return 400, not 500', async (t) => {
  const sb = await createSandbox({ port: PORT, label: 'E3a' });
  try {
    const { cookie } = await sb.login();
    const post = (url, body) => sb.request(url, { method: 'POST', csrf: true, cookie, body });
    const out = {
      moveNull: (await post('/api/files/move', { items: [null], destRoot: 'Files', destFolderPath: '' })).status,
      deleteNull: (await post('/api/files/delete', { items: [null] })).status,
      moveNumber: (await post('/api/files/move', { items: [123], destRoot: 'Files', destFolderPath: '' })).status,
      deleteString: (await post('/api/files/delete', { items: ['a.txt'] })).status,
      bodyIsArray: (await post('/api/files/mkdir', [1, 2, 3])).status,
      bodyIsNull: (await post('/api/files/rename', 'null')).status
    };
    t.diagnostic(JSON.stringify(out));
    for (const [k, s] of Object.entries(out)) assert.equal(s, 400, `${k} -> ${s}`);
    assert.ok(fs.existsSync(path.join(sb.dirs.shared, 'a.txt')), 'a.txt must not be deleted by a string item');
  } finally {
    await sb.close();
  }
});

test('[E3b] Array / duplicate query parameters return 400', async (t) => {
  const sb = await createSandbox({ port: PORT, label: 'E3b' });
  try {
    const { cookie } = await sb.login();
    const out = {
      listPathArray: await sb.request('/api/files/list?root=Files&path=docs&path=photos', { cookie }),
      listRootArray: await sb.request('/api/files/list?root=Files&root=Files', { cookie }),
      downloadPathArray: await sb.request('/api/files/download?root=Files&path=a.txt&path=readme.txt', { cookie }),
      searchQArray: await sb.request('/api/search?q=a&q=b', { cookie }),
      bracketObject: await sb.request('/api/files/list?root=Files&path[x]=1', { cookie })
    };
    for (const [k, r] of Object.entries(out)) t.diagnostic(`${k}: ${r.status} ${r.text.slice(0, 90)}`);
    for (const [k, r] of Object.entries(out)) assert.equal(r.status, 400, `${k} -> ${r.status}`);
  } finally {
    await sb.close();
  }
});

test('[E3c] __proto__ / constructor pollution, deep nesting, 5 MB JSON, method override', async (t) => {
  const sb = await createSandbox({ port: PORT, label: 'E3c' });
  try {
    const { cookie } = await sb.login();
    const proto = await sb.request('/api/files/mkdir', {
      method: 'POST', csrf: true, cookie,
      body: '{"__proto__":{"authenticated":true,"root":"Files","name":"polluted"},"constructor":{"prototype":{"authenticated":true}}}',
      headers: { 'Content-Type': 'application/json' }
    });
    const unauthAfter = await sb.request('/api/roots');
    const deep = await sb.request('/api/files/mkdir', {
      method: 'POST', csrf: true, cookie,
      body: '['.repeat(50000) + ']'.repeat(50000),
      headers: { 'Content-Type': 'application/json' }
    });
    const huge = await sb.request('/api/files/mkdir', {
      method: 'POST', csrf: true, cookie,
      body: { root: 'Files', name: 'x', pad: 'A'.repeat(5 * 1024 * 1024) }
    });
    const override = await sb.request('/api/trash/empty', { cookie, headers: { 'X-HTTP-Method-Override': 'DELETE' } });
    const health = await sb.request('/health');
    t.diagnostic(`__proto__ body: ${proto.status}; unauth /api/roots after: ${unauthAfter.status}; 50k-deep JSON: ${deep.status}; 5MB JSON: ${huge.status}; GET+X-HTTP-Method-Override: ${override.status}; health: ${health.status}`);
    assert.ok(proto.status >= 400 && proto.status < 500);
    assert.equal(unauthAfter.status, 401);
    assert.ok(deep.status >= 400 && deep.status < 500, `deep JSON -> ${deep.status}`);
    assert.equal(huge.status, 413);
    assert.equal(override.status, 404);
    assert.equal(health.status, 200);
  } finally {
    await sb.close();
  }
});

test('[D2a] RTLO / bidi control characters in folder and file names are stripped or rejected', async (t) => {
  const sb = await createSandbox({ port: PORT, label: 'D2a' });
  try {
    const { cookie } = await sb.login();
    const mk = await sb.request('/api/files/mkdir', { method: 'POST', csrf: true, cookie, body: { root: 'Files', parentPath: '', name: 'invoice\u202Efdp.exe' } });
    const up = await sb.uploadFile(cookie, { fileName: 'photo\u202Egpj.exe', content: 'MZ fake' });
    const ren = await sb.request('/api/files/rename', { method: 'POST', csrf: true, cookie, body: { root: 'Files', path: 'a.txt', newName: 'cv\u2066\u202Etxt.scr' } });
    const onDisk = fs.readdirSync(sb.dirs.shared);
    const bad = onDisk.filter((n) => /[\u200e\u200f\u202a-\u202e\u2066-\u2069]/.test(n));
    t.diagnostic(`mkdir ${mk.status}; upload ${up.stage}/${up.res.status}; rename ${ren.status}`);
    t.diagnostic(`names on disk containing bidi controls: ${JSON.stringify(bad)}`);
    assert.deepEqual(bad, [], 'attack worked: bidi override characters stored in file names');
  } finally {
    await sb.close();
  }
});

test('[D2b] Zero-width characters in names are stripped or rejected', async (t) => {
  const sb = await createSandbox({ port: PORT, label: 'D2b' });
  try {
    const { cookie } = await sb.login();
    const up1 = await sb.uploadFile(cookie, { fileName: 'pay\u200Broll.txt', content: 'x' });
    const up2 = await sb.uploadFile(cookie, { fileName: '\uFEFFreport.txt', content: 'y' });
    const mk = await sb.request('/api/files/mkdir', { method: 'POST', csrf: true, cookie, body: { root: 'Files', parentPath: '', name: 'Tax\u200DReturns' } });
    const onDisk = fs.readdirSync(sb.dirs.shared);
    const bad = onDisk.filter((n) => /[\u200b-\u200d\u2060\ufeff]/.test(n));
    t.diagnostic(`uploads ${up1.res.status}/${up2.res.status}; mkdir ${mk.status}; zero-width names on disk: ${JSON.stringify(bad)}`);
    assert.deepEqual(bad, [], 'attack worked: zero-width characters stored in file names');
  } finally {
    await sb.close();
  }
});

test('[E1] HTML/script in names and search: stored safely, JSON + nosniff, CSP blocks inline script', async (t) => {
  const sb = await createSandbox({ port: PORT, label: 'E1' });
  try {
    const { cookie } = await sb.login();
    const mk = await sb.request('/api/files/mkdir', { method: 'POST', csrf: true, cookie, body: { root: 'Files', parentPath: '', name: '<img src=x onerror=alert(1)>' } });
    const search = await sb.request(`/api/search?q=${encodeURIComponent('<script>alert(1)</script>')}`, { cookie });
    const index = await sb.request('/');
    const csp = String(index.headers['content-security-policy'] || '');
    const onDisk = fs.readdirSync(sb.dirs.shared);
    t.diagnostic(`mkdir ${mk.status} stored as ${JSON.stringify(mk.json && mk.json.name)}; search ${search.status} ${search.headers['content-type']} nosniff=${search.headers['x-content-type-options']}`);
    t.diagnostic(`CSP: ${csp}`);
    assert.ok(!onDisk.some((n) => n.includes('<') || n.includes('>')));
    assert.match(String(search.headers['content-type']), /application\/json/);
    assert.equal(search.headers['x-content-type-options'], 'nosniff');
    assert.match(csp, /script-src 'self'/);
    assert.ok(!/unsafe-inline|unsafe-eval/.test(csp));
  } finally {
    await sb.close();
  }
});

test('[E2] Content-Disposition with unicode / separators has no raw CR/LF and is RFC 5987 encoded', async (t) => {
  const sb = await createSandbox({
    port: PORT,
    label: 'E2',
    setup: (s) => fs.writeFileSync(path.join(s.dirs.shared, 'résumé; name=evil.txt'), 'cv')
  });
  try {
    const { cookie } = await sb.login();
    const res = await sb.request(`/api/files/download?root=Files&path=${encodeURIComponent('résumé; name=evil.txt')}`, { cookie });
    const cd = String(res.headers['content-disposition']);
    t.diagnostic(`${res.status} Content-Disposition: ${cd}`);
    assert.equal(res.status, 200);
    assert.ok(!/[\r\n]/.test(cd));
    assert.match(cd, /^attachment; filename="r_sum_; name=evil.txt"; filename\*=UTF-8''/);
  } finally {
    await sb.close();
  }
});

defineIntegrityTest(test);
