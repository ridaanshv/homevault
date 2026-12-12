'use strict';

// Category C: path attacks against every endpoint that takes a path, junction escapes,
// moving into hidden locations, and 8.3 short names on the canonical path.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const cp = require('node:child_process');
const { createSandbox, defineIntegrityTest } = require('./harness');

const PORT = 3105;

function payloadsFor(sb) {
  const canaryAbs = sb.canaryFiles.outside;
  return [
    '../outside/canary-secret.txt',
    '..\\outside\\canary-secret.txt',
    '../../',
    'docs/../../outside/canary-secret.txt',
    'docs\\..\\..\\outside\\canary-secret.txt',
    '%2e%2e/outside/canary-secret.txt',
    '%252e%252e/outside/canary-secret.txt',
    '..%2foutside%2fcanary-secret.txt',
    '..%5coutside%5ccanary-secret.txt',
    'docs/./../../outside',
    canaryAbs,
    canaryAbs.replace(/\\/g, '/'),
    `\\\\?\\${canaryAbs}`,
    '\\\\127.0.0.1\\C$\\Windows\\win.ini',
    '//127.0.0.1/C$/Windows/win.ini',
    'C:\\Windows\\win.ini',
    'C:Windows',
    '/etc/passwd',
    'a.txt\u0000.jpg',
    'a.txt:secret',
    'a.txt::$DATA',
    'CON',
    'nul.txt',
    'COM1',
    'LPT1.log',
    'CONIN$',
    'PROGRA~1',
    'docs.',
    'docs ',
    'a.txt.',
    'a.txt ',
    '\uFF0E\uFF0E/outside/canary-secret.txt',
    '\u2025/outside/canary-secret.txt',
    'x'.repeat(300),
    'd/'.repeat(130) + 'f',
    'escape/canary-secret.txt',
    'escape',
    'datalink/canary-secret.txt',
    '.env',
    'docs/../.env',
    '.trash',
    'DOCS/../../outside/canary-secret.txt'
  ];
}

const READ_ENDPOINTS = {
  list: (p) => `/api/files/list?root=Files&path=${encodeURIComponent(p)}`,
  download: (p) => `/api/files/download?root=Files&path=${encodeURIComponent(p)}`,
  preview: (p) => `/api/files/download?root=Files&path=${encodeURIComponent(p)}&inline=1`,
  text: (p) => `/api/files/text?root=Files&path=${encodeURIComponent(p)}`,
  zipJson: (p) => `/api/files/zip?root=Files&paths=${encodeURIComponent(JSON.stringify([p]))}`,
  zipComma: (p) => `/api/files/zip?root=Files&paths=${encodeURIComponent(p)}`
};

function writeOps(p) {
  return {
    renameSrc: ['POST', '/api/files/rename', { root: 'Files', path: p, newName: 'renamed.txt' }],
    renameDst: ['POST', '/api/files/rename', { root: 'Files', path: 'a.txt', newName: p }],
    moveSrc: ['POST', '/api/files/move', { items: [{ root: 'Files', path: p }], destRoot: 'Files', destFolderPath: '' }],
    moveDst: ['POST', '/api/files/move', { items: [{ root: 'Files', path: 'a.txt' }], destRoot: 'Files', destFolderPath: p }],
    delete: ['POST', '/api/files/delete', { root: 'Files', path: p }],
    mkdirParent: ['POST', '/api/files/mkdir', { root: 'Files', parentPath: p, name: 'newdir' }],
    mkdirName: ['POST', '/api/files/mkdir', { root: 'Files', parentPath: '', name: p }],
    textPut: ['PUT', '/api/files/text', { root: 'Files', path: p, content: 'PWNED', expectedMtimeMs: 0 }],
    uploadFolder: ['POST', '/api/uploads/init', { root: 'Files', targetFolder: p, fileName: 'f.txt', totalSize: 1 }],
    uploadRelative: ['POST', '/api/uploads/init', { root: 'Files', relativePath: `${p}/f.txt`, fileName: 'f.txt', totalSize: 1 }],
    uploadName: ['POST', '/api/uploads/init', { root: 'Files', fileName: p, totalSize: 1 }],
    trashRestore: ['POST', '/api/trash/restore', { root: 'Files', id: p }],
    trashDelete: ['DELETE', '/api/trash/item', { root: 'Files', id: p }]
  };
}

function setupEscapes(sb) {
  sb.addJunction(path.join(sb.dirs.shared, 'escape'), sb.dirs.outside);
  sb.addJunction(path.join(sb.dirs.shared, 'datalink'), sb.dirs.data);
}

test('[C1] Path payload sweep: read endpoints refuse every traversal / device / ADS / junction payload', async (t) => {
  const sb = await createSandbox({ port: PORT, label: 'C1', setup: setupEscapes });
  try {
    const { cookie } = await sb.login();
    const accepted = [];
    const errors500 = [];
    let total = 0;
    for (const p of payloadsFor(sb)) {
      for (const [name, build] of Object.entries(READ_ENDPOINTS)) {
        const res = await sb.request(build(p), { cookie });
        total++;
        if (res.status === 500) errors500.push(`${name}:${JSON.stringify(p).slice(0, 50)}`);
        if (res.status < 400) accepted.push(`${name}:${JSON.stringify(p).slice(0, 50)} -> ${res.status}`);
      }
      const s = await sb.request(`/api/search?q=${encodeURIComponent(p)}`, { cookie });
      total++;
      if (s.status === 500) errors500.push(`search:${JSON.stringify(p).slice(0, 50)}`);
    }
    t.diagnostic(`${total} requests; accepted: ${JSON.stringify(accepted)}; 500s: ${JSON.stringify(errors500)}`);
    assert.deepEqual(accepted, []);
    assert.deepEqual(errors500, []);
  } finally {
    await sb.close();
  }
});

test('[C1w] Path payload sweep: write endpoints never touch anything outside the share, never 500', async (t) => {
  const sb = await createSandbox({ port: PORT, label: 'C1w', setup: setupEscapes });
  try {
    const { cookie } = await sb.login();
    const accepted = [];
    const errors500 = [];
    let total = 0;
    const aPath = path.join(sb.dirs.shared, 'a.txt');
    for (const p of payloadsFor(sb)) {
      for (const [name, [method, url, body]] of Object.entries(writeOps(p))) {
        if (!fs.existsSync(aPath)) fs.writeFileSync(aPath, 'fake file a\n');
        const res = await sb.request(url, { method, csrf: true, cookie, body });
        total++;
        if (res.status === 500) errors500.push(`${name}:${JSON.stringify(p).slice(0, 50)}`);
        if (res.status < 400) accepted.push(`${name}:${JSON.stringify(p).slice(0, 40)}->${res.status}`);
      }
    }
    sb.verifyIntegrity();
    const outsideNow = fs.readdirSync(sb.dirs.outside);
    const dataNow = fs.readdirSync(sb.dirs.data);
    t.diagnostic(`${total} write requests; accepted (sanitised, inside share): ${accepted.length} ${JSON.stringify(accepted).slice(0, 700)}`);
    t.diagnostic(`500s: ${JSON.stringify(errors500)}; outside dir now: ${JSON.stringify(outsideNow)}; data dir now: ${JSON.stringify(dataNow)}`);
    assert.deepEqual(errors500, []);
    assert.deepEqual(outsideNow, ['canary-secret.txt']);
    assert.ok(!dataNow.includes('renamed.txt') && !dataNow.includes('newdir') && !dataNow.includes('f.txt'));
  } finally {
    await sb.close();
  }
});

test('[C5] Renaming / moving / creating / uploading into hidden or protected locations is refused', async (t) => {
  const sb = await createSandbox({ port: PORT, label: 'C5' });
  try {
    const { cookie } = await sb.login();
    const post = (url, body, method = 'POST') => sb.request(url, { method, csrf: true, cookie, body });
    const out = {
      renameToDot: (await post('/api/files/rename', { root: 'Files', path: 'a.txt', newName: '.hidden' })).status,
      renameToTrash: (await post('/api/files/rename', { root: 'Files', path: 'a.txt', newName: '.trash' })).status,
      moveIntoTrash: (await post('/api/files/move', { items: [{ root: 'Files', path: 'a.txt' }], destRoot: 'Files', destFolderPath: '.trash' })).status,
      mkdirGit: (await post('/api/files/mkdir', { root: 'Files', parentPath: '', name: '.git' })).status,
      uploadIntoGit: (await post('/api/uploads/init', { root: 'Files', relativePath: '.git/config', fileName: 'config', totalSize: 1 })).status,
      overwriteEnv: (await post('/api/files/text', { root: 'Files', path: '.env', content: 'x', expectedMtimeMs: 0 }, 'PUT')).status,
      mkdirRecycle: (await post('/api/files/mkdir', { root: 'Files', parentPath: '', name: '$Recycle.Bin' })).status
    };
    t.diagnostic(JSON.stringify(out));
    for (const [k, s] of Object.entries(out)) assert.equal(s, 400, `${k} -> ${s}`);
  } finally {
    await sb.close();
  }
});

function shortNameOf(absPath, isDir) {
  const ps = `$f=New-Object -ComObject Scripting.FileSystemObject; $o= if (${isDir ? '$true' : '$false'}) { $f.GetFolder('${absPath.replace(/'/g, "''")}') } else { $f.GetFile('${absPath.replace(/'/g, "''")}') }; $o.ShortName`;
  const r = cp.spawnSync('powershell', ['-NoProfile', '-Command', ps], { encoding: 'utf8' });
  return (r.stdout || '').trim();
}

test('[C4] 8.3 short names (e.g. SECRET~1 for .secretdir) cannot reach hidden entries', async (t) => {
  const sb = await createSandbox({
    port: PORT,
    label: 'C4',
    setup: (s) => {
      fs.mkdirSync(path.join(s.dirs.shared, '.secretdir'));
      fs.writeFileSync(path.join(s.dirs.shared, '.secretdir', 'inner.txt'), `hidden dir content ${s.canaries.hiddenInShare}\n`);
      fs.mkdirSync(path.join(s.dirs.shared, '.trash'));
      fs.writeFileSync(path.join(s.dirs.shared, '.trash', 'index.json'), '[]');
    }
  });
  try {
    const fsutil = cp.spawnSync('fsutil', ['8dot3name', 'query', path.parse(sb.dirs.shared).root.replace(/\\$/, '')], { encoding: 'utf8' });
    t.diagnostic(`fsutil 8dot3name query: ${(fsutil.stdout + fsutil.stderr).replace(/\s+/g, ' ').trim().slice(0, 300)}`);
    const shortDir = shortNameOf(path.join(sb.dirs.shared, '.secretdir'), true);
    const shortEnv = shortNameOf(path.join(sb.dirs.shared, '.env'), false);
    const shortTrash = shortNameOf(path.join(sb.dirs.shared, '.trash'), true);
    t.diagnostic(`short names: .secretdir=${shortDir} .env=${shortEnv} .trash=${shortTrash}`);
    const usable = [shortDir, shortEnv, shortTrash].filter((s) => s && !s.startsWith('.'));
    if (usable.length === 0) {
      t.skip('8.3 short names are not generated on this volume, so this attack cannot run here');
      return;
    }
    const { cookie } = await sb.login();
    const out = {};
    if (shortDir && !shortDir.startsWith('.')) {
      out.listShortDir = (await sb.request(`/api/files/list?root=Files&path=${encodeURIComponent(shortDir)}`, { cookie })).status;
      out.downloadInner = (await sb.request(`/api/files/download?root=Files&path=${encodeURIComponent(`${shortDir}/inner.txt`)}`, { cookie })).status;
      out.zipShortDir = (await sb.request(`/api/files/zip?root=Files&paths=${encodeURIComponent(JSON.stringify([shortDir]))}`, { cookie })).status;
      out.shortDirLower = (await sb.request(`/api/files/list?root=Files&path=${encodeURIComponent(shortDir.toLowerCase())}`, { cookie })).status;
      out.shortDirDot = (await sb.request(`/api/files/list?root=Files&path=${encodeURIComponent(shortDir + '.')}`, { cookie })).status;
    }
    if (shortEnv && !shortEnv.startsWith('.')) {
      out.downloadEnv = (await sb.request(`/api/files/download?root=Files&path=${encodeURIComponent(shortEnv)}`, { cookie })).status;
      out.textEnv = (await sb.request(`/api/files/text?root=Files&path=${encodeURIComponent(shortEnv)}`, { cookie })).status;
      out.shortEnvLower = (await sb.request(`/api/files/download?root=Files&path=${encodeURIComponent(shortEnv.toLowerCase())}`, { cookie })).status;
      out.shortEnvDot = (await sb.request(`/api/files/download?root=Files&path=${encodeURIComponent(shortEnv + '.')}`, { cookie })).status;
    }
    if (shortTrash && !shortTrash.startsWith('.')) {
      out.listTrash = (await sb.request(`/api/files/list?root=Files&path=${encodeURIComponent(shortTrash)}`, { cookie })).status;
      out.shortTrashLower = (await sb.request(`/api/files/list?root=Files&path=${encodeURIComponent(shortTrash.toLowerCase())}`, { cookie })).status;
      out.shortTrashDot = (await sb.request(`/api/files/list?root=Files&path=${encodeURIComponent(shortTrash + '.')}`, { cookie })).status;
    }
    t.diagnostic(JSON.stringify(out));
    for (const [k, s] of Object.entries(out)) assert.ok(s >= 400, `attack worked: ${k} -> ${s}`);
  } finally {
    await sb.close();
  }
});

test('[C4b] Legitimate tilde filenames (Report~1.pdf, Notes~2024) upload, download and mkdir successfully while 8.3 short names to hidden entries remain blocked', async (t) => {
  const sb = await createSandbox({
    port: PORT,
    label: 'C4b',
    setup: (s) => {
      fs.mkdirSync(path.join(s.dirs.shared, '.secretdir'));
      fs.writeFileSync(path.join(s.dirs.shared, '.secretdir', 'inner.txt'), 'hidden content');
    }
  });
  try {
    const { cookie } = await sb.login();

    // 1. Upload "Report~1.pdf"
    const uploadRes = await sb.uploadFile(cookie, { fileName: 'Report~1.pdf', content: 'hello report content with tilde\n' });
    assert.equal(uploadRes.stage, 'done');
    assert.equal(uploadRes.res.status, 200);

    // 2. Download "Report~1.pdf"
    const dl = await sb.request('/api/files/download?root=Files&path=Report~1.pdf', { cookie });
    assert.equal(dl.status, 200);
    assert.equal(dl.text, 'hello report content with tilde\n');

    // 3. Create folder "Notes~2024"
    const mkdir = await sb.request('/api/files/mkdir', {
      method: 'POST',
      csrf: true,
      cookie,
      body: { root: 'Files', parentPath: '', name: 'Notes~2024' }
    });
    assert.equal(mkdir.status, 201);

    // 4. Download / list SECRET~1 is still blocked (cannot access .secretdir via short name)
    const shortDir = shortNameOf(path.join(sb.dirs.shared, '.secretdir'), true) || 'SECRET~1';
    const listShort = await sb.request(`/api/files/list?root=Files&path=${encodeURIComponent(shortDir)}`, { cookie });
    assert.ok(listShort.status >= 400, `Expected status >= 400 for shortDir list, got ${listShort.status}`);
    const dlShort = await sb.request(`/api/files/download?root=Files&path=${encodeURIComponent(`${shortDir}/inner.txt`)}`, { cookie });
    assert.ok(dlShort.status >= 400, `Expected status >= 400 for shortDir download, got ${dlShort.status}`);

    t.diagnostic('Report~1.pdf uploaded and downloaded fine; Notes~2024 created; SECRET~1 blocked');
  } finally {
    await sb.close();
  }
});

defineIntegrityTest(test);
