'use strict';

const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');
const crypto = require('node:crypto');
const cp = require('node:child_process');
const sharp = require('sharp');
const { hashPassword } = require('../src/auth');

const PROJECT_DIR = path.resolve(__dirname, '..');
const STAGING_BASE = 'C:\\HomeVaultStaging';
const STAGING_DATA = path.join(STAGING_BASE, 'data');
const STAGING_SHARES = path.join(STAGING_BASE, 'shares');
const SHARE_PRIMARY = path.join(STAGING_SHARES, 'PrimaryShare');
const SHARE_MEDIA = path.join(STAGING_SHARES, 'MediaArchive');
const STAGING_ENV_FILE = path.join(STAGING_BASE, 'staging.env');
const STAGING_CREDS_FILE = path.join(STAGING_BASE, 'staging_creds.json');
const STAGING_PID_FILE = path.join(STAGING_BASE, 'staging.pid');

const STAGING_PORT = 3200;
const STAGING_ADMIN_PORT = 3201;

function isPortInUse(port) {
  return new Promise((resolve) => {
    const s = http.createServer();
    s.once('error', (err) => {
      if (err.code === 'EADDRINUSE') resolve(true);
      else resolve(false);
    });
    s.once('listening', () => {
      s.close(() => resolve(false));
    });
    s.listen(port, '127.0.0.1');
  });
}

function normalizePath(p) {
  return path.resolve(p).toLowerCase().replace(/[\\/]+$/, '');
}

function isPathOverlap(pathA, pathB) {
  const a = normalizePath(pathA);
  const b = normalizePath(pathB);
  return a === b || a.startsWith(b + path.sep) || b.startsWith(a + path.sep);
}

function readLiveEnvSafe() {
  const liveEnvPath = path.join(PROJECT_DIR, '.env');
  if (!fs.existsSync(liveEnvPath)) return {};
  const content = fs.readFileSync(liveEnvPath, 'utf8');
  const res = {};
  for (const line of content.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eq = trimmed.indexOf('=');
    if (eq > 0) {
      res[trimmed.slice(0, eq).trim()] = trimmed.slice(eq + 1).trim();
    }
  }
  return res;
}

function safetyCheck() {
  const liveEnv = readLiveEnvSafe();
  const liveDataDir = liveEnv.DATA_DIR ? path.resolve(liveEnv.DATA_DIR) : null;
  const liveRoots = liveEnv.STORAGE_ROOTS || '';

  // 1. Refuse live .env path
  if (normalizePath(STAGING_ENV_FILE) === normalizePath(path.join(PROJECT_DIR, '.env'))) {
    throw new Error('Safety check failed: staging env file points to live .env');
  }

  // 2. Refuse overlap with live DATA_DIR
  if (liveDataDir) {
    if (isPathOverlap(STAGING_DATA, liveDataDir) || isPathOverlap(STAGING_BASE, liveDataDir)) {
      throw new Error(`Safety check failed: Staging folder (${STAGING_BASE}) overlaps live DATA_DIR (${liveDataDir})`);
    }
  }

  // 3. Refuse overlap with live storage roots
  if (liveRoots) {
    const roots = liveRoots.split(';').map((r) => {
      const eq = r.indexOf('=');
      return eq > 0 ? r.slice(eq + 1).trim() : '';
    }).filter(Boolean);

    for (const r of roots) {
      if (isPathOverlap(SHARE_PRIMARY, r) || isPathOverlap(SHARE_MEDIA, r) || isPathOverlap(STAGING_BASE, r)) {
        throw new Error(`Safety check failed: Staging folder (${STAGING_BASE}) overlaps live shared folder (${r})`);
      }
    }
  }

  // 4. Refuse overlap with project root directory
  if (isPathOverlap(STAGING_BASE, PROJECT_DIR)) {
    throw new Error(`Safety check failed: Staging folder overlaps project directory (${PROJECT_DIR})`);
  }
}

async function createFixtures() {
  fs.mkdirSync(STAGING_BASE, { recursive: true });
  fs.mkdirSync(STAGING_DATA, { recursive: true });
  fs.mkdirSync(SHARE_PRIMARY, { recursive: true });
  fs.mkdirSync(SHARE_MEDIA, { recursive: true });

  // 1. Nested folders
  const pProjects = path.join(SHARE_PRIMARY, 'Documents', 'Projects', '2026');
  const pArchive = path.join(SHARE_PRIMARY, 'Documents', 'Projects', 'Archive');
  const pPhotos = path.join(SHARE_PRIMARY, 'FamilyPhotos');
  const pNotes = path.join(SHARE_PRIMARY, 'Notes');
  fs.mkdirSync(pProjects, { recursive: true });
  fs.mkdirSync(pArchive, { recursive: true });
  fs.mkdirSync(pPhotos, { recursive: true });
  fs.mkdirSync(pNotes, { recursive: true });

  // 2. Long and unicode names
  fs.writeFileSync(
    path.join(pProjects, 'Very_Long_Quarterly_Financial_Architecture_Report_2026_Final_Revision_Approved_v4.txt'),
    'Quarterly architecture and cloud infrastructure report for fiscal year 2026.\nAll metrics within safe thresholds.\n',
    'utf8'
  );
  fs.writeFileSync(
    path.join(pProjects, 'café_résumé_日本語_тест_🌟.txt'),
    'Unicode support test content: Café, Résumé, 日本語, Тестовый документ, 🌟 sparkles.\n',
    'utf8'
  );

  // 3. Script-like text in filename (safe Windows filename)
  fs.writeFileSync(
    path.join(pProjects, 'test_img_src_x_onerror_alert(1).txt'),
    'Filename and content test simulating injection attacks. Safe DOM rendering should not execute.\n',
    'utf8'
  );

  // 4. Text and markdown files for editor
  fs.writeFileSync(
    path.join(pNotes, 'ideas.md'),
    '# Home Vault Staging Ideas\n\n- Fast folder navigation\n- Stream media directly\n- Instant search\n',
    'utf8'
  );
  fs.writeFileSync(
    path.join(SHARE_PRIMARY, 'README.md'),
    '# Home Vault Staging Instance\n\nThis is a temporary staging filesystem for reviewing UI improvements.\n',
    'utf8'
  );
  fs.writeFileSync(
    path.join(pProjects, 'specs.json'),
    JSON.stringify({ version: '2.0.0', stage: 'staging', safe: true }, null, 2),
    'utf8'
  );

  // 5. Zero-byte file
  fs.writeFileSync(path.join(SHARE_PRIMARY, 'empty_marker.txt'), Buffer.alloc(0));

  // 6. 50 MB sample file for upload/download progress
  const bigFilePath = path.join(SHARE_PRIMARY, 'large_dataset_sample_50MB.dat');
  if (!fs.existsSync(bigFilePath) || fs.statSync(bigFilePath).size !== 50 * 1024 * 1024) {
    const chunk = crypto.randomBytes(1024 * 1024); // 1 MB chunk
    const fd = fs.openSync(bigFilePath, 'w');
    for (let i = 0; i < 50; i++) {
      fs.writeSync(fd, chunk);
    }
    fs.closeSync(fd);
  }

  // 7. Valid images for thumbnails (several sizes) using sharp
  const imgSmall = await sharp({
    create: { width: 120, height: 120, channels: 3, background: { r: 59, g: 130, b: 246 } }
  }).png().toBuffer();
  fs.writeFileSync(path.join(pPhotos, 'thumbnail_small.png'), imgSmall);

  const imgMed = await sharp({
    create: { width: 640, height: 480, channels: 3, background: { r: 16, g: 185, b: 129 } }
  }).jpeg({ quality: 85 }).toBuffer();
  fs.writeFileSync(path.join(pPhotos, 'landscape_medium.jpg'), imgMed);

  const imgLarge = await sharp({
    create: { width: 1280, height: 720, channels: 3, background: { r: 245, g: 158, b: 11 } }
  }).jpeg({ quality: 90 }).toBuffer();
  fs.writeFileSync(path.join(pPhotos, 'photo_highres.jpg'), imgLarge);

  // 8. Small valid PDF
  const minimalPdf = `%PDF-1.4
1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj
2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj
3 0 obj<</Type/Page/MediaBox[0 0 300 144]/Parent 2 0 R/Resources<<>>/Contents 4 0 R>>endobj
4 0 obj<</Length 44>>stream
BT /F1 18 Tf 50 100 Td (Home Vault Staging PDF) Tj ET
endstream
endobj
xref
0 5
0000000000 65535 f 
0000000009 00000 n 
0000000053 00000 n 
0000000102 00000 n 
0000000196 00000 n 
trailer<</Size 5/Root 1 0 R>>
startxref
289
%%EOF
`;
  fs.writeFileSync(path.join(SHARE_PRIMARY, 'Documents', 'sample_document.pdf'), minimalPdf, 'utf8');

  // 9. Items already in Trash
  const trashDir = path.join(SHARE_PRIMARY, '.trash');
  fs.mkdirSync(trashDir, { recursive: true });
  fs.writeFileSync(path.join(trashDir, 'trashed_draft.docx'), 'Sample trashed document content\n', 'utf8');
  fs.writeFileSync(path.join(trashDir, 'deleted_photo.png'), imgSmall);

  // 10. Second share: MediaArchive
  fs.writeFileSync(path.join(SHARE_MEDIA, 'sample_audio.mp3'), Buffer.from('ID3\x03\x00\x00\x00\x00\x00#TIT2\x00\x00\x00\r\x00\x00Staging Audio'));
  fs.writeFileSync(path.join(SHARE_MEDIA, 'sample_clip.mp4'), Buffer.from('\x00\x00\x00 ftypisom\x00\x00\x02\x00isomiso2mp41'));
  fs.writeFileSync(path.join(SHARE_MEDIA, 'media_manifest.txt'), 'Media archive staging documents and clips.\n', 'utf8');
}

function getOrGenerateStagingPassword() {
  if (fs.existsSync(STAGING_CREDS_FILE)) {
    try {
      const data = JSON.parse(fs.readFileSync(STAGING_CREDS_FILE, 'utf8'));
      if (data && data.passphrase && data.hash) return data;
    } catch (_) {}
  }

  // Generate strong throwaway password
  const passphrase = `Staging-Vault-${crypto.randomBytes(6).toString('hex')}`;
  const hash = hashPassword(passphrase);
  const creds = { passphrase, hash, createdAt: new Date().toISOString() };
  fs.writeFileSync(STAGING_CREDS_FILE, JSON.stringify(creds, null, 2), 'utf8');
  return creds;
}

function ensureStagingEnv() {
  const creds = getOrGenerateStagingPassword();
  const sessionSecret = crypto.randomBytes(32).toString('hex');
  const envContent = [
    `PORT=${STAGING_PORT}`,
    `HOST=127.0.0.1`,
    `BASE_URL=http://127.0.0.1:${STAGING_PORT}`,
    `ADMIN_PORT=${STAGING_ADMIN_PORT}`,
    `ADMIN_ENABLED=true`,
    `PASSWORD_HASH=${creds.hash}`,
    `SESSION_SECRET=${sessionSecret}`,
    `DATA_DIR=${STAGING_DATA}`,
    `STORAGE_ROOTS=PrimaryDocs=${SHARE_PRIMARY};MediaArchive=${SHARE_MEDIA}`,
    `MAX_UPLOAD_SIZE_BYTES=104857600`,
    `RATE_LIMIT_MAX_ATTEMPTS=20`,
    `NODE_ENV=development`
  ].join('\n') + '\n';

  fs.writeFileSync(STAGING_ENV_FILE, envContent, 'utf8');
  return creds;
}

function fetchBuffer(url) {
  return new Promise((resolve, reject) => {
    http.get(url, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks) }));
    }).on('error', reject);
  });
}

function sha256Short(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex').slice(0, 16);
}

async function verifyAssetHashes() {
  console.log('\n--- Automatic Staging Asset Freshness Check ---');
  const checks = [
    { url: `http://127.0.0.1:${STAGING_PORT}/styles.css`, disk: path.join(PROJECT_DIR, 'public', 'styles.css') },
    { url: `http://127.0.0.1:${STAGING_PORT}/app.js`, disk: path.join(PROJECT_DIR, 'public', 'app.js') },
    { url: `http://127.0.0.1:${STAGING_PORT}/sw.js`, disk: path.join(PROJECT_DIR, 'public', 'sw.js') },
    { url: `http://127.0.0.1:${STAGING_PORT}/`, disk: path.join(PROJECT_DIR, 'public', 'index.html') },
    { url: `http://127.0.0.1:${STAGING_ADMIN_PORT}/admin.js`, disk: path.join(PROJECT_DIR, 'admin-public', 'admin.js') },
    { url: `http://127.0.0.1:${STAGING_ADMIN_PORT}/`, disk: path.join(PROJECT_DIR, 'admin-public', 'index.html') }
  ];

  let allFresh = true;
  for (const item of checks) {
    try {
      const resp = await fetchBuffer(item.url);
      const diskBuf = fs.readFileSync(item.disk);
      const respHash = sha256Short(resp.body);
      const diskHash = sha256Short(diskBuf);
      const match = respHash === diskHash;
      if (!match) allFresh = false;
      const statusLabel = match ? '✔ FRESH (matches disk)' : '✖ STALE (differs from disk)';
      console.log(`  ${item.url.padEnd(38)} -> ${statusLabel} [sha256:${respHash}]`);
    } catch (err) {
      allFresh = false;
      console.log(`  ${item.url.padEnd(38)} -> ✖ ERROR: ${err.message}`);
    }
  }

  if (allFresh) {
    console.log('✔ All served staging assets match on-disk source files byte-for-byte.');
  } else {
    console.warn('⚠ Asset hash mismatch detected: one or more files differ from disk!');
  }
  return allFresh;
}

async function waitForServer(port, pathStr = '/health', maxMs = 6000) {
  const start = Date.now();
  while (Date.now() - start < maxMs) {
    try {
      const res = await fetchBuffer(`http://127.0.0.1:${port}${pathStr}`);
      if (res.status === 200) return true;
    } catch (_) {}
    await new Promise((r) => setTimeout(r, 200));
  }
  return false;
}

async function startStaging() {
  console.log('=== Starting Home Vault Staging Instance ===');
  safetyCheck();

  // Check ports
  if (await isPortInUse(STAGING_PORT)) {
    throw new Error(`Port ${STAGING_PORT} is already in use on 127.0.0.1. Stop the running instance first.`);
  }
  if (await isPortInUse(STAGING_ADMIN_PORT)) {
    throw new Error(`Port ${STAGING_ADMIN_PORT} is already in use on 127.0.0.1. Stop the running instance first.`);
  }

  console.log('Initializing staging directories and generating local fixtures...');
  await createFixtures();
  const creds = ensureStagingEnv();

  console.log(`Launching server.js with staging config (${STAGING_ENV_FILE})...`);
  const serverScript = path.join(PROJECT_DIR, 'server.js');
  const psCmd = `(Start-Process -FilePath '${process.execPath.replace(/'/g, "''")}' -ArgumentList '"${serverScript.replace(/"/g, '`"')}" --env "${STAGING_ENV_FILE.replace(/"/g, '`"')}"' -WorkingDirectory '${PROJECT_DIR.replace(/'/g, "''")}' -WindowStyle Hidden -PassThru).Id`;
  const pidOut = cp.execSync(`powershell -NoProfile -Command "${psCmd}"`, { encoding: 'utf8' }).trim();
  const childPid = parseInt(pidOut, 10);
  if (!isNaN(childPid) && childPid > 0) {
    fs.writeFileSync(STAGING_PID_FILE, String(childPid), 'utf8');
  }

  console.log(`Waiting for staging services on 127.0.0.1:${STAGING_PORT} and 127.0.0.1:${STAGING_ADMIN_PORT}...`);
  const mainOk = await waitForServer(STAGING_PORT, '/health', 8000);
  const adminOk = await waitForServer(STAGING_ADMIN_PORT, '/', 8000);

  if (!mainOk || !adminOk) {
    throw new Error(`Staging instance failed to respond within 8s (Main:${mainOk}, Admin:${adminOk})`);
  }

  await verifyAssetHashes();

  console.log('\n======================================================');
  console.log('🚀 Home Vault Staging Instance IS READY!');
  console.log(`   Main Vault URL : http://127.0.0.1:${STAGING_PORT}/`);
  console.log(`   Admin Share URL: http://127.0.0.1:${STAGING_ADMIN_PORT}/`);
  console.log(`   Throwaway Pwd  : ${creds.passphrase}`);
  console.log(`   Staging Root   : ${STAGING_BASE}`);
  console.log(`   To Stop Staging: npm run staging:stop`);
  console.log('======================================================\n');
}

async function stopStaging() {
  console.log('=== Stopping Home Vault Staging Instance ===');
  let killedAny = false;

  if (fs.existsSync(STAGING_PID_FILE)) {
    const pidStr = fs.readFileSync(STAGING_PID_FILE, 'utf8').trim();
    const pid = parseInt(pidStr, 10);
    if (!isNaN(pid)) {
      try {
        process.kill(pid, 'SIGKILL');
        console.log(`Killed staging process PID ${pid}.`);
        killedAny = true;
      } catch (err) {
        console.log(`Note: Process ${pid} was not running (${err.message}).`);
      }
    }
    fs.unlinkSync(STAGING_PID_FILE);
  }

  // Double check and terminate any process on ports 3200 and 3201
  for (const port of [STAGING_PORT, STAGING_ADMIN_PORT]) {
    try {
      const out = cp.execSync(`powershell -NoProfile -Command "(Get-NetTCPConnection -LocalPort ${port} -State Listen -ErrorAction SilentlyContinue).OwningProcess"`, {
        encoding: 'utf8'
      }).trim();
      const p = parseInt(out, 10);
      if (!isNaN(p) && p > 0) {
        process.kill(p, 'SIGKILL');
        console.log(`Stopped remaining listener process on port ${port} (PID ${p}).`);
        killedAny = true;
      }
    } catch (_) {}
  }

  if (killedAny) {
    console.log('✔ Staging instance stopped successfully.');
  } else {
    console.log('Staging instance was not running.');
  }
}

async function resetStaging() {
  console.log('=== Resetting Home Vault Staging Fixtures ===');
  await stopStaging();
  await createFixtures();
  console.log('✔ Staging fixtures reset successfully.');
  await startStaging();
}

async function main() {
  const action = process.argv[2] || 'start';
  try {
    if (action === 'start') {
      await startStaging();
    } else if (action === 'stop') {
      await stopStaging();
    } else if (action === 'reset') {
      await resetStaging();
    } else if (action === 'check') {
      await verifyAssetHashes();
    } else {
      console.error(`Unknown action: ${action}. Use start, stop, reset, or check.`);
      process.exit(1);
    }
  } catch (err) {
    console.error(`\n[Staging Error] ${err.message}`);
    process.exit(1);
  }
}

main();
