import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import os from 'node:os';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');

const { createApp } = require(path.join(ROOT_DIR, 'src', 'app.js'));
const { createAdminServer } = require(path.join(ROOT_DIR, 'src', 'admin.js'));
const { hashPassword } = require(path.join(ROOT_DIR, 'src', 'auth.js'));
const { syncMountJunctions } = require(path.join(ROOT_DIR, 'src', 'mount-sync.js'));

const CLSID = '{7E4B9A2C-3F1D-4A8E-9C51-82D04A1F6B90}';
const ICO_PATH = path.join(ROOT_DIR, 'public', 'icons', 'homevault.ico');
const CONNECTOR_DIR = path.join(ROOT_DIR, 'explorer-connector');
const CONNECTOR_ICO_PATH = path.join(CONNECTOR_DIR, 'homevault.ico');
const INSTALL_PS1 = path.join(CONNECTOR_DIR, 'install-homevault-explorer.ps1');
const UNINSTALL_PS1 = path.join(CONNECTOR_DIR, 'uninstall-homevault-explorer.ps1');
const SMB_PS1 = path.join(CONNECTOR_DIR, 'setup-host-smb.ps1');
const RUN_SERVICE_PS1 = path.join(ROOT_DIR, 'scripts', 'run-service.ps1');
const ATTACH_WRAPPER_PS1 = path.join(ROOT_DIR, 'scripts', 'attach-service-wrapper.ps1');

let passed = 0;
let failed = 0;

async function check(name, fn) {
  try {
    await fn();
    passed++;
    console.log(`  [PASS] ${passed}. ${name}`);
  } catch (err) {
    failed++;
    console.error(`  [FAIL] ${name}`);
    console.error(`         ${err.message}`);
  }
}

function httpRequest(urlStr, options = {}) {
  return new Promise((resolve, reject) => {
    const url = new URL(urlStr);
    const method = options.method || 'GET';
    const headers = Object.assign({ Connection: 'close' }, options.headers || {});
    let bodyBuf = null;
    if (options.body !== undefined) {
      bodyBuf = Buffer.from(typeof options.body === 'string' ? options.body : JSON.stringify(options.body));
      headers['Content-Type'] = 'application/json';
      headers['Content-Length'] = String(bodyBuf.length);
    }
    const req = http.request(url, { method, headers, timeout: 15000 }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const buffer = Buffer.concat(chunks);
        resolve({
          status: res.statusCode,
          headers: res.headers,
          buffer,
          text: buffer.toString('utf8')
        });
      });
    });
    req.on('timeout', () => req.destroy(new Error(`Timeout requesting ${urlStr}`)));
    req.on('error', reject);
    if (bodyBuf) req.write(bodyBuf);
    req.end();
  });
}

// Parse Central Directory filenames from a ZIP buffer (zero dependencies)
function listZipEntries(zipBuf) {
  const names = [];
  // Scan for Central Directory File Header signature: 0x02014b50 ("PK\x01\x02")
  for (let i = 0; i <= zipBuf.length - 46; i++) {
    if (
      zipBuf[i] === 0x50 &&
      zipBuf[i + 1] === 0x4b &&
      zipBuf[i + 2] === 0x01 &&
      zipBuf[i + 3] === 0x02
    ) {
      const nameLen = zipBuf.readUInt16LE(i + 28);
      const extraLen = zipBuf.readUInt16LE(i + 30);
      const commentLen = zipBuf.readUInt16LE(i + 32);
      const nameStart = i + 46;
      if (nameStart + nameLen <= zipBuf.length) {
        names.push(zipBuf.subarray(nameStart, nameStart + nameLen).toString('utf8'));
        i = nameStart + nameLen + extraLen + commentLen - 1;
      }
    }
  }
  return names;
}

function runPowerShell(args) {
  return execFileSync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', ...args], {
    encoding: 'utf8',
    windowsHide: true
  });
}

function inspectRegistryState() {
  const script = `
    $clsid = '${CLSID}'
    $hkcu = [Microsoft.Win32.Registry]::CurrentUser
    function ReadVal($subPath, $name) {
      $k = $hkcu.OpenSubKey($subPath)
      if ($null -eq $k) { return $null }
      try {
        $val = $k.GetValue($name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        if ($null -eq $val) { return $null }
        $kind = $k.GetValueKind($name).ToString()
        if ($kind -eq 'DWord') {
          $u32 = [BitConverter]::ToUInt32([BitConverter]::GetBytes([int]$val), 0)
          return @{ value = $u32; kind = $kind }
        }
        return @{ value = $val; kind = $kind }
      } finally { $k.Close() }
    }
    $result = @{
      clsidExists = ($null -ne $hkcu.OpenSubKey("Software\\Classes\\CLSID\\$clsid"))
      wowExists = ($null -ne $hkcu.OpenSubKey("Software\\Classes\\WOW6432Node\\CLSID\\$clsid"))
      nsExists = ($null -ne $hkcu.OpenSubKey("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Desktop\\NameSpace\\$clsid"))
      clsidDefault = ReadVal "Software\\Classes\\CLSID\\$clsid" ''
      pinned = ReadVal "Software\\Classes\\CLSID\\$clsid" 'System.IsPinnedToNameSpaceTree'
      sortOrder = ReadVal "Software\\Classes\\CLSID\\$clsid" 'SortOrderIndex'
      defaultIcon = ReadVal "Software\\Classes\\CLSID\\$clsid\\DefaultIcon" ''
      inProcDefault = ReadVal "Software\\Classes\\CLSID\\$clsid\\InProcServer32" ''
      threadingModel = ReadVal "Software\\Classes\\CLSID\\$clsid\\InProcServer32" 'ThreadingModel'
      instanceClsid = ReadVal "Software\\Classes\\CLSID\\$clsid\\Instance" 'CLSID'
      bagAttrs = ReadVal "Software\\Classes\\CLSID\\$clsid\\Instance\\InitPropertyBag" 'Attributes'
      bagTarget = ReadVal "Software\\Classes\\CLSID\\$clsid\\Instance\\InitPropertyBag" 'TargetFolderPath'
      sfFlags = ReadVal "Software\\Classes\\CLSID\\$clsid\\ShellFolder" 'FolderValueFlags'
      sfAttrs = ReadVal "Software\\Classes\\CLSID\\$clsid\\ShellFolder" 'Attributes'
      wowTarget = ReadVal "Software\\Classes\\WOW6432Node\\CLSID\\$clsid\\Instance\\InitPropertyBag" 'TargetFolderPath'
      nsDefault = ReadVal "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Desktop\\NameSpace\\$clsid" ''
      hideDesktop = ReadVal "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\HideDesktopIcons\\NewStartPanel" $clsid
    }
    $result | ConvertTo-Json -Depth 5
  `;
  const out = runPowerShell(['-Command', script]);
  return JSON.parse(out);
}

console.log('=== Home Vault Explorer Connector Verification Suite ===\n');

// --- Group 1: ICO Binary Validation ---
const icoBuf = fs.readFileSync(ICO_PATH);

await check('public/icons/homevault.ico starts with valid ICO header bytes (00 00 01 00)', () => {
  assert.equal(icoBuf.subarray(0, 4).toString('hex'), '00000100');
});

await check('public/icons/homevault.ico contains >= 4 embedded PNG frames (16, 32, 48, 256)', () => {
  const count = icoBuf.readUInt16LE(4);
  assert.ok(count >= 4, `Expected >= 4 frames, got ${count}`);
  const sizes = [];
  for (let i = 0; i < count; i++) {
    const entryOffset = 6 + i * 16;
    const w = icoBuf[entryOffset] === 0 ? 256 : icoBuf[entryOffset];
    const h = icoBuf[entryOffset + 1] === 0 ? 256 : icoBuf[entryOffset + 1];
    const imgSize = icoBuf.readUInt32LE(entryOffset + 8);
    const imgOffset = icoBuf.readUInt32LE(entryOffset + 12);
    assert.equal(w, h, `Frame ${i} must be square`);
    assert.ok(imgSize > 0, `Frame ${i} must be non-empty`);
    assert.equal(
      icoBuf.subarray(imgOffset, imgOffset + 8).toString('hex'),
      '89504e470d0a1a0a',
      `Frame ${i} (${w}x${h}) must start with PNG magic signature`
    );
    sizes.push(w);
  }
  assert.deepEqual(sizes, [16, 32, 48, 256]);
});

await check('explorer-connector/homevault.ico exists and matches public/icons/homevault.ico byte-for-byte', () => {
  assert.ok(fs.existsSync(CONNECTOR_ICO_PATH));
  const copyBuf = fs.readFileSync(CONNECTOR_ICO_PATH);
  assert.ok(icoBuf.equals(copyBuf), 'Connector ICO must match public ICO');
});

// --- Group 2: PowerShell AST Syntax Validation ---
for (const psFile of [INSTALL_PS1, UNINSTALL_PS1, SMB_PS1, RUN_SERVICE_PS1, ATTACH_WRAPPER_PS1]) {
  await check(`PowerShell AST syntax check passes with 0 errors for ${path.basename(psFile)}`, () => {
    const escaped = psFile.replace(/'/g, "''");
    const cmd = `$tokens=$null; $errs=$null; [void][System.Management.Automation.Language.Parser]::ParseFile('${escaped}', [ref]$tokens, [ref]$errs); Write-Output $errs.Count`;
    const count = Number(runPowerShell(['-Command', cmd]).trim());
    assert.equal(count, 0, `Syntax errors found in ${psFile}: ${count}`);
  });
}

// --- Group 3: Authenticated Download Endpoint & ZIP Integrity (isolated test server) ---
const tempBase = fs.mkdtempSync(path.join(os.tmpdir(), 'hv-explorer-verify-'));
const tempShare = path.join(tempBase, 'Share');
const tempData = path.join(tempBase, 'Data');
fs.mkdirSync(tempShare, { recursive: true });
fs.mkdirSync(tempData, { recursive: true });

const testPassword = 'explorer-verify-password-2026';
const testConfig = {
  port: 0,
  host: '127.0.0.1',
  passwordHash: hashPassword(testPassword),
  sessionSecret: crypto.randomBytes(32).toString('hex'),
  roots: new Map([['Share', { name: 'Share', configuredPath: tempShare, realPath: tempShare }]]),
  dataDir: tempData,
  envPath: path.join(tempBase, '.env'),
  maxUploadBytes: 10 * 1024 * 1024,
  minFreeDiskBytes: 50 * 1024 * 1024,
  searchMaxEntries: 1000,
  searchRescanMs: 60000
};

const appInstance = createApp(testConfig);
const testServer = http.createServer(appInstance.app);
await new Promise((res) => testServer.listen(0, '127.0.0.1', res));
const testBaseUrl = `http://127.0.0.1:${testServer.address().port}`;

try {
  await check('GET /api/explorer-connector/download returns 401 when unauthenticated', async () => {
    const res = await httpRequest(`${testBaseUrl}/api/explorer-connector/download`);
    assert.equal(res.status, 401);
  });

  let authCookie = '';
  await check('POST /auth/login issues valid session cookie with X-Vault-Csrf: 1', async () => {
    const loginRes = await httpRequest(`${testBaseUrl}/auth/login`, {
      method: 'POST',
      headers: { 'X-Vault-Csrf': '1' },
      body: { password: testPassword }
    });
    assert.equal(loginRes.status, 200);
    authCookie = (loginRes.headers['set-cookie'] || []).map((c) => c.split(';')[0]).join('; ');
    assert.ok(authCookie.length > 0, 'Session cookie must be present');
  });

  let zipBuffer = null;
  await check('GET /api/explorer-connector/download returns 200 application/zip with PK\\x03\\x04 magic bytes when authenticated', async () => {
    const res = await httpRequest(`${testBaseUrl}/api/explorer-connector/download`, {
      headers: { Cookie: authCookie }
    });
    assert.equal(res.status, 200);
    assert.ok(String(res.headers['content-type'] || '').includes('application/zip'));
    assert.ok(String(res.headers['content-disposition'] || '').includes('HomeVault-Explorer-Connector.zip'));
    assert.equal(res.buffer.subarray(0, 4).toString('hex'), '504b0304');
    zipBuffer = res.buffer;
  });

  await check('Downloaded HomeVault-Explorer-Connector.zip contains all 6 required connector files', () => {
    assert.ok(zipBuffer, 'ZIP buffer must exist');
    const entries = listZipEntries(zipBuffer).sort();
    const expected = [
      'Install-HomeVault-Explorer.bat',
      'README.txt',
      'Uninstall-HomeVault-Explorer.bat',
      'homevault.ico',
      'install-homevault-explorer.ps1',
      'uninstall-homevault-explorer.ps1'
    ].sort();
    assert.deepEqual(entries, expected);
  });

  await check('Home Vault Web UI serves Windows Explorer sidebar button and modal markup', async () => {
    const res = await httpRequest(`${testBaseUrl}/`);
    assert.equal(res.status, 200);
    assert.ok(res.text.includes('id="explorer-connector-btn"'));
    assert.ok(res.text.includes('id="explorer-connector-modal"'));
    assert.ok(res.text.includes('href="/api/explorer-connector/download"'));
  });
} finally {
  await new Promise((res) => testServer.close(res));
  if (appInstance.closeResources) appInstance.closeResources();
  fs.rmSync(tempBase, { recursive: true, force: true });
}

// --- Group 4: Local Installer / Uninstaller Registry Lifecycle on host PC ---
const localIconPath = path.join(process.env.LOCALAPPDATA, 'HomeVault', 'homevault.ico');

await check('install-homevault-explorer.ps1 runs cleanly in local mode on host PC', () => {
  const out = runPowerShell(['-File', INSTALL_PS1]);
  assert.ok(out.includes('Success!'), `Expected Success output, got: ${out}`);
});

const installedReg = inspectRegistryState();

await check('Icon copied to %LOCALAPPDATA%\\HomeVault\\homevault.ico and matches source', () => {
  assert.ok(fs.existsSync(localIconPath), `Missing ${localIconPath}`);
  assert.ok(fs.readFileSync(localIconPath).equals(icoBuf));
});

await check('HKCU CLSID root registers DisplayName="Home Vault", System.IsPinnedToNameSpaceTree=1, SortOrderIndex=66', () => {
  assert.equal(installedReg.clsidExists, true);
  assert.equal(installedReg.clsidDefault?.value, 'Home Vault');
  assert.equal(installedReg.pinned?.value, 1);
  assert.equal(installedReg.sortOrder?.value, 66);
});

await check('HKCU CLSID DefaultIcon and InProcServer32 registered with REG_EXPAND_SZ and Apartment ThreadingModel', () => {
  assert.equal(installedReg.defaultIcon?.value, '%LOCALAPPDATA%\\HomeVault\\homevault.ico,0');
  assert.equal(installedReg.defaultIcon?.kind, 'ExpandString');
  assert.equal(installedReg.inProcDefault?.value, '%SystemRoot%\\system32\\shell32.dll');
  assert.equal(installedReg.inProcDefault?.kind, 'ExpandString');
  assert.equal(installedReg.threadingModel?.value, 'Apartment');
});

await check('HKCU CLSID Instance & InitPropertyBag point to C:\\HomeVaultMount with Attributes=17', () => {
  assert.equal(installedReg.instanceClsid?.value, '{0E5AAE11-A475-4c5b-AB00-C66DE400274E}');
  assert.equal(installedReg.bagAttrs?.value, 17);
  assert.equal(installedReg.bagTarget?.value, 'C:\\HomeVaultMount');
});

await check('HKCU CLSID ShellFolder has FolderValueFlags=40 and Attributes=0xF080004D', () => {
  assert.equal(installedReg.sfFlags?.value, 40);
  assert.equal(installedReg.sfAttrs?.value, 0xf080004d);
});

await check('HKCU WOW6432Node CLSID registered for 32-bit Open/Save dialogs pointing to C:\\HomeVaultMount', () => {
  assert.equal(installedReg.wowExists, true);
  assert.equal(installedReg.wowTarget?.value, 'C:\\HomeVaultMount');
});

await check('HKCU Desktop\\NameSpace entry registered and HideDesktopIcons\\NewStartPanel set to 1', () => {
  assert.equal(installedReg.nsExists, true);
  assert.equal(installedReg.nsDefault?.value, 'Home Vault');
  assert.equal(installedReg.hideDesktop?.value, 1);
});

await check('uninstall-homevault-explorer.ps1 removes all HKCU keys, HideDesktopIcons value, and cached icon', () => {
  runPowerShell(['-File', UNINSTALL_PS1]);
  const afterUninstall = inspectRegistryState();
  assert.equal(afterUninstall.clsidExists, false);
  assert.equal(afterUninstall.wowExists, false);
  assert.equal(afterUninstall.nsExists, false);
  assert.equal(afterUninstall.hideDesktop, null);
  assert.equal(fs.existsSync(localIconPath), false);
});

await check('uninstall-homevault-explorer.ps1 is 100% idempotent when run a second time', () => {
  runPowerShell(['-File', UNINSTALL_PS1]);
  const afterSecond = inspectRegistryState();
  assert.equal(afterSecond.clsidExists, false);
  assert.equal(afterSecond.nsExists, false);
});

await check('Re-running install-homevault-explorer.ps1 restores active Home Vault Explorer sidebar entry', () => {
  runPowerShell(['-File', INSTALL_PS1]);
  const restored = inspectRegistryState();
  assert.equal(restored.clsidExists, true);
  assert.equal(restored.nsExists, true);
  assert.equal(restored.pinned?.value, 1);
  assert.equal(restored.sortOrder?.value, 66);
  assert.equal(restored.bagTarget?.value, 'C:\\HomeVaultMount');
  assert.equal(restored.hideDesktop?.value, 1);
  assert.ok(fs.existsSync(localIconPath));
});

// --- Group 5: Mount Sync & Admin Share Sync Verification ---
await check('syncMountJunctions creates junctions, removes stale junctions safely without touching target files, and skips real files', () => {
  const mTmp = fs.mkdtempSync(path.join(os.tmpdir(), 'hv-mount-unit-'));
  try {
    const dirA = path.join(mTmp, 'TargetA');
    const dirB = path.join(mTmp, 'TargetB');
    const mountDir = path.join(mTmp, 'MountRoot');
    fs.mkdirSync(dirA, { recursive: true });
    fs.mkdirSync(dirB, { recursive: true });
    fs.mkdirSync(mountDir, { recursive: true });
    const preciousFileB = path.join(dirB, 'precious.txt');
    fs.writeFileSync(preciousFileB, 'do-not-delete', 'utf8');
    const realNoteInMount = path.join(mountDir, 'real-note.txt');
    fs.writeFileSync(realNoteInMount, 'keep-me', 'utf8');

    // Sync Alpha + Beta
    const roots1 = new Map([
      ['Alpha', { name: 'Alpha', configuredPath: dirA, realPath: dirA }],
      ['Beta', { name: 'Beta', configuredPath: dirB, realPath: dirB }]
    ]);
    syncMountJunctions(roots1, mountDir);
    assert.equal(fs.lstatSync(path.join(mountDir, 'Alpha')).isSymbolicLink(), true);
    assert.equal(fs.lstatSync(path.join(mountDir, 'Beta')).isSymbolicLink(), true);
    assert.equal(fs.realpathSync(path.join(mountDir, 'Beta')).toLowerCase(), fs.realpathSync(dirB).toLowerCase());

    // Remove Beta -> stale Beta junction removed, precious.txt in TargetB untouched, real-note.txt untouched
    const roots2 = new Map([['Alpha', { name: 'Alpha', configuredPath: dirA, realPath: dirA }]]);
    const res2 = syncMountJunctions(roots2, mountDir);
    assert.deepEqual(res2.removed, ['Beta']);
    assert.equal(fs.existsSync(path.join(mountDir, 'Beta')), false);
    assert.equal(fs.readFileSync(preciousFileB, 'utf8'), 'do-not-delete');
    assert.equal(fs.readFileSync(realNoteInMount, 'utf8'), 'keep-me');

    // Clean up Alpha junction before removing temp dir
    syncMountJunctions(new Map(), mountDir);
  } finally {
    fs.rmSync(mTmp, { recursive: true, force: true });
  }
});

await check('Admin UI share add/remove automatically syncs NTFS junctions in mountDir', async () => {
  const aTmp = fs.mkdtempSync(path.join(os.tmpdir(), 'hv-admin-mount-'));
  const share1 = path.join(aTmp, 'DocsShare');
  const share2 = path.join(aTmp, 'MediaShare');
  const dataDir = path.join(aTmp, 'Data');
  const mountDir = path.join(aTmp, 'Mount');
  fs.mkdirSync(share1, { recursive: true });
  fs.mkdirSync(share2, { recursive: true });
  fs.mkdirSync(dataDir, { recursive: true });
  const mediaFile = path.join(share2, 'movie.mp4');
  fs.writeFileSync(mediaFile, 'video-bytes', 'utf8');

  const pw = 'admin-mount-pass-123';
  const envFile = path.join(aTmp, '.env');
  fs.writeFileSync(envFile, `STORAGE_ROOTS=Docs|${share1}\n`, 'utf8');

  const cfg = {
    port: 0,
    adminPort: 0,
    adminEnabled: true,
    host: '127.0.0.1',
    passwordHash: hashPassword(pw),
    sessionSecret: crypto.randomBytes(32).toString('hex'),
    roots: new Map([['Docs', { name: 'Docs', configuredPath: share1, realPath: fs.realpathSync(share1) }]]),
    dataDir: fs.realpathSync(dataDir),
    mountDir,
    envPath: envFile,
    maxUploadBytes: 10 * 1024 * 1024,
    minFreeDiskBytes: 1024 * 1024,
    searchMaxEntries: 1000,
    searchRescanMs: 0
  };

  const mainBundle = createApp(cfg);
  const adminBundle = createAdminServer(cfg, { logger: mainBundle.logger, searchIndex: mainBundle.searchIndex });
  await new Promise((r) => adminBundle.server.listen(0, '127.0.0.1', r));
  const adminPort = adminBundle.server.address().port;
  const adminBase = `http://127.0.0.1:${adminPort}`;
  const adminHeaders = { Host: `127.0.0.1:${adminPort}`, Origin: adminBase, 'X-Vault-Csrf': '1' };

  try {
    // Startup synced Docs
    assert.equal(fs.lstatSync(path.join(mountDir, 'Docs')).isSymbolicLink(), true);

    const loginRes = await httpRequest(`${adminBase}/admin-api/login`, {
      method: 'POST',
      headers: adminHeaders,
      body: { password: pw }
    });
    assert.equal(loginRes.status, 200);
    const cookie = (loginRes.headers['set-cookie'] || []).map((c) => c.split(';')[0]).join('; ');

    // Add Media share -> Media junction appears
    const addRes = await httpRequest(`${adminBase}/admin-api/shares/add`, {
      method: 'POST',
      headers: { ...adminHeaders, Cookie: cookie },
      body: { name: 'Media', path: share2, password: pw }
    });
    assert.equal(addRes.status, 200);
    assert.equal(fs.lstatSync(path.join(mountDir, 'Media')).isSymbolicLink(), true);

    // Remove Media share -> Media junction removed, movie.mp4 untouched
    const remRes = await httpRequest(`${adminBase}/admin-api/shares/remove`, {
      method: 'POST',
      headers: { ...adminHeaders, Cookie: cookie },
      body: { name: 'Media', password: pw }
    });
    assert.equal(remRes.status, 200);
    assert.equal(fs.existsSync(path.join(mountDir, 'Media')), false);
    assert.equal(fs.readFileSync(mediaFile, 'utf8'), 'video-bytes');

    syncMountJunctions(new Map(), mountDir);
  } finally {
    await adminBundle.close();
    mainBundle.closeResources();
    fs.rmSync(aTmp, { recursive: true, force: true });
  }
});

await check('Live C:\\HomeVaultMount contains ONLY STORAGE_ROOTS junctions (Pictures, D drive) and zero internal data files', () => {
  const liveMount = 'C:\\HomeVaultMount';
  assert.ok(fs.existsSync(liveMount), 'C:\\HomeVaultMount must exist');
  const items = fs.readdirSync(liveMount).sort();
  assert.deepEqual(items, ['D drive', 'Pictures']);
  for (const forbidden of ['.env.bak', 'logs', 'env-history', 'upload-staging']) {
    assert.ok(!items.includes(forbidden), `Forbidden internal entry ${forbidden} found in C:\\HomeVaultMount`);
  }
  assert.equal(fs.lstatSync(path.join(liveMount, 'Pictures')).isSymbolicLink(), true);
  assert.equal(fs.lstatSync(path.join(liveMount, 'D drive')).isSymbolicLink(), true);
  assert.equal(fs.realpathSync(path.join(liveMount, 'Pictures')).toLowerCase(), path.join(os.homedir(), 'Pictures').toLowerCase());
  assert.ok(fs.existsSync(fs.realpathSync(path.join(liveMount, 'D drive'))));
});

await check('setup-host-smb.ps1 enforces HomeVaultSMB least-privilege user, NTFS DENY on dataDir, risky-target audit, and non-Tailscale firewall blocks', () => {
  const smbScript = fs.readFileSync(SMB_PS1, 'utf8');
  assert.ok(smbScript.includes("[string]$SharePath = 'C:\\HomeVaultMount'"));
  assert.ok(smbScript.includes("[string]$SmbUserName = 'HomeVaultSMB'"));
  assert.ok(!smbScript.includes(os.userInfo().username), 'setup-host-smb.ps1 must NEVER grant SMB access to interactive user');
  assert.ok(smbScript.includes('Read-Host') && smbScript.includes('-AsSecureString'));
  assert.ok(smbScript.includes('SeDenyInteractiveLogonRight'));
  assert.ok(smbScript.includes('-EncryptData $true'));
  assert.ok(smbScript.includes('/deny "${LocalAccount}:(OI)(CI)(F)"'));
  assert.ok(smbScript.includes('Disable-NetFirewallRule'));
  assert.ok(smbScript.includes('HomeVault SMB (Block Non-Tailscale IPv4)'));
  for (const dirName of ['WindowsApps', 'WpSystem', 'WUDownloadCache', '$WINDOWS.~TMP', 'SteamLibrary']) {
    assert.ok(smbScript.includes(dirName), `setup-host-smb.ps1 must audit risky folder ${dirName}`);
  }
});

await check('Dynamic drive-letter selection falls back cleanly on V: collisions (W:-Z:, then descending) and uninstaller detects any mapped letter', () => {
  const installEsc = INSTALL_PS1.replace(/'/g, "''");
  const uninstallEsc = UNINSTALL_PS1.replace(/'/g, "''");
  const psTest = `
    . '${installEsc}' -LoadHelpersOnly
    . '${uninstallEsc}' -LoadHelpersOnly
    $unc = '\\\\your-host.ts.net\\HomeVault'
    $r1 = Select-VaultDriveLetter -PreferredLetter 'V' -TargetUnc $unc -ExistingMappings @{} -OccupiedLetters @('C','D')
    $r2 = Select-VaultDriveLetter -PreferredLetter 'V' -TargetUnc $unc -ExistingMappings @{ 'V' = '\\\\nas\\other' } -OccupiedLetters @('C','D','V')
    $r3 = Select-VaultDriveLetter -PreferredLetter 'V' -TargetUnc $unc -ExistingMappings @{ 'V' = '\\\\nas\\other' } -OccupiedLetters @('C','D','V','W','X','Y','Z')
    $r4 = Select-VaultDriveLetter -PreferredLetter 'V' -TargetUnc $unc -ExistingMappings @{ 'V' = '\\\\nas\\other'; 'Y' = $unc } -OccupiedLetters @('C','D','V','Y')
    $found = Find-VaultMappedDrives -ExpectedUnc $unc -MockMappings @{ 'V' = '\\\\nas\\other'; 'W' = $unc; 'Z' = $unc }
    @{
      freeV = $r1.Letter
      vTakenPickW = $r2.Letter
      vzTakenPickU = $r3.Letter
      reuseY = $r4.Letter
      reuseFlag = $r4.AlreadyMapped
      uninstallFound = @($found)
    } | ConvertTo-Json -Compress
  `;
  const parsed = JSON.parse(runPowerShell(['-Command', psTest]).trim());
  assert.equal(parsed.freeV, 'V');
  assert.equal(parsed.vTakenPickW, 'W');
  assert.equal(parsed.vzTakenPickU, 'U');
  assert.equal(parsed.reuseY, 'Y');
  assert.equal(parsed.reuseFlag, true);
  assert.deepEqual(parsed.uninstallFound.sort(), ['W:', 'Z:']);
});

await check('Explorer UX docs include HomeVaultSMB & ZIP Unblock instructions, duplicate style.css is removed, and SW cache is v10', () => {
  const readme = fs.readFileSync(path.join(CONNECTOR_DIR, 'README.txt'), 'utf8');
  const html = fs.readFileSync(path.join(ROOT_DIR, 'public', 'index.html'), 'utf8');
  const sw = fs.readFileSync(path.join(ROOT_DIR, 'public', 'sw.js'), 'utf8');
  assert.ok(readme.includes('HomeVaultSMB') && readme.includes('Unblock'));
  assert.ok(html.includes('HomeVaultSMB') && html.includes('Unblock'));
  assert.equal(fs.existsSync(path.join(ROOT_DIR, 'public', 'style.css')), false, 'Duplicate public/style.css must be deleted');
  assert.equal(fs.existsSync(path.join(ROOT_DIR, 'public', 'styles.css')), true, 'Canonical public/styles.css must exist');
  assert.ok(sw.includes("const CACHE_NAME = 'home-vault-shell-v10';"));
});

await check('Web UI includes Pinned Folders home/sidebar section and URL hash deep-linking', () => {
  const html = fs.readFileSync(path.join(ROOT_DIR, 'public', 'index.html'), 'utf8');
  const appJs = fs.readFileSync(path.join(ROOT_DIR, 'public', 'app.js'), 'utf8');
  assert.ok(html.includes('id="pinned-sidebar-section"'));
  assert.ok(html.includes('id="pins-nav"'));
  assert.ok(html.includes('id="pin-folder-btn"'));
  assert.ok(appJs.includes('togglePinFolder'));
  assert.ok(appJs.includes('parseFolderHash'));
  assert.ok(appJs.includes('syncFolderHash'));
  const renderRootsMatch = appJs.match(/function renderRootsSidebar\(\)\s*\{[\s\S]*?\r?\n  \}\r?\n/);
  assert.ok(renderRootsMatch, 'renderRootsSidebar() must exist');
  const nonClickCalls = renderRootsMatch[0]
    .replace(/btn\.addEventListener\('click',[\s\S]*?\}\);/, '')
    .match(/\brenderRootsSidebar\s*\(/g) || [];
  assert.equal(nonClickCalls.length, 1, 'renderRootsSidebar() must not call itself outside click handler');
  assert.equal(/renderRootsSidebar\s*\(\)\s*;\s*renderPinsSidebar/.test(appJs), false);
});

await check('Web UI has Back button navigation and streamed download progress bar without raw download link navigation', () => {
  const html = fs.readFileSync(path.join(ROOT_DIR, 'public', 'index.html'), 'utf8');
  const appJs = fs.readFileSync(path.join(ROOT_DIR, 'public', 'app.js'), 'utf8');
  assert.ok(html.includes('id="folder-back-btn"'));
  assert.ok(html.includes('id="preview-close-btn"') && html.includes('Back'));
  assert.ok(html.includes('id="preview-download-btn"'));
  assert.ok(html.includes('id="preview-download-bar"'));
  assert.ok(html.includes('id="preview-download-progress"'));
  assert.equal(html.includes('id="preview-download-link"'), false, 'Raw <a id="preview-download-link"> must be replaced by streamed download button');
  assert.ok(appJs.includes('startTrackedDownload'));
  assert.ok(appJs.includes('MAX_BUFFERED_DOWNLOAD_BYTES'));
  assert.ok(appJs.includes('navigateFolderBack'));
});

// --- Group 5: Live Service Health & Endpoint Integrity ---
await check('Live HomeVault (:3000) /health returns 200 OK and /icons/homevault.ico returns 200', async () => {
  const health = await httpRequest('http://127.0.0.1:3000/health');
  assert.equal(health.status, 200);
  assert.equal(health.text.trim(), 'ok');
  const ico = await httpRequest('http://127.0.0.1:3000/icons/homevault.ico');
  assert.equal(ico.status, 200);
  assert.equal(ico.buffer.subarray(0, 4).toString('hex'), '00000100');
  const unauthDl = await httpRequest('http://127.0.0.1:3000/api/explorer-connector/download');
  assert.equal(unauthDl.status, 401);
});

await check('Live ClipDrop (:3220) remains intact and returns 200 OK', async () => {
  const res = await httpRequest('http://127.0.0.1:3220/');
  assert.equal(res.status, 200);
});

await check('Live WinDockEcosystem (:8620) remains intact and returns 200 OK', async () => {
  const res = await httpRequest('http://127.0.0.1:8620/health');
  assert.equal(res.status, 200);
});

console.log(`\nSummary: ${passed} passed, ${failed} failed (total ${passed + failed} assertions)`);
if (failed > 0 || passed < 20) {
  process.exit(1);
}
