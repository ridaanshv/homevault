'use strict';

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');

function normalizeForCompare(p) {
  const resolved = path.resolve(p).replace(/[\\/]+$/, '');
  return process.platform === 'win32' ? resolved.toLowerCase() : resolved;
}

function isDriveRoot(p) {
  const resolved = path.resolve(p);
  const parsed = path.parse(resolved);
  const stripped = resolved.replace(/[\\/]+$/, '');
  const rootStripped = parsed.root.replace(/[\\/]+$/, '');
  return stripped.toLowerCase() === rootStripped.toLowerCase();
}

function isSameOrSubpath(parentDir, candidateDir) {
  const parentNorm = normalizeForCompare(parentDir);
  const candidateNorm = normalizeForCompare(candidateDir);
  if (parentNorm === candidateNorm) return true;
  const prefix = parentNorm + path.sep;
  return candidateNorm.startsWith(prefix);
}

function getForbiddenSystemPaths() {
  const forbidden = new Set();
  const home = os.homedir();
  if (home) {
    forbidden.add(normalizeForCompare(home));
    // The folder holding every user profile (C:\Users) would expose all homes at once.
    forbidden.add(normalizeForCompare(path.dirname(home)));
  }
  if (process.env.USERPROFILE) forbidden.add(normalizeForCompare(process.env.USERPROFILE));

  const systemCandidates = [
    process.env.WINDIR || 'C:\\Windows',
    process.env.SystemRoot || 'C:\\Windows',
    process.env.ProgramFiles || 'C:\\Program Files',
    process.env['ProgramFiles(x86)'] || 'C:\\Program Files (x86)',
    process.env.ProgramW6432 || 'C:\\Program Files',
    process.env.ProgramData || 'C:\\ProgramData',
    'C:\\Windows',
    'C:\\Program Files',
    'C:\\Program Files (x86)',
    'C:\\ProgramData',
    // The app's own install folder holds .env secrets and code.
    path.resolve(__dirname, '..')
  ];

  return {
    exactUserProfiles: forbidden,
    systemTrees: systemCandidates.filter(Boolean)
  };
}

const { validateCandidateShare } = require('./share-validation');

function validateRootFolder(name, rawPath, context = {}) {
  const result = validateCandidateShare(name, rawPath, context);
  if (!result.valid) {
    throw new Error(result.error);
  }
  return {
    name: result.name,
    configuredPath: result.configuredPath,
    realPath: result.realPath
  };
}

function parseStorageRoots(rawRootsString, dataDir = null) {
  if (!rawRootsString || !rawRootsString.trim()) {
    return new Map();
  }

  const entries = rawRootsString
    .split(';')
    .map((s) => s.trim())
    .filter(Boolean);

  if (entries.length === 0) {
    return new Map();
  }

  const roots = new Map();
  for (const entry of entries) {
    const pipeIdx = entry.indexOf('|');
    const eqIdx = entry.indexOf('=');
    let delimIdx = -1;
    if (pipeIdx > 0 && (eqIdx <= 0 || pipeIdx < eqIdx)) {
      delimIdx = pipeIdx;
    } else if (eqIdx > 0) {
      delimIdx = eqIdx;
    }
    if (delimIdx <= 0 || delimIdx === entry.length - 1) {
      throw new Error(
        `Malformed STORAGE_ROOTS entry "${entry}". Expected format Name=AbsolutePath (for example Files=D:\\VaultFiles).`
      );
    }
    const name = entry.slice(0, delimIdx).trim();
    const rawPath = entry.slice(delimIdx + 1).trim();
    if (roots.has(name)) {
      throw new Error(`Duplicate root name "${name}" in STORAGE_ROOTS.`);
    }
    const existingShares = Array.from(roots.values());
    const validated = validateRootFolder(name, rawPath, {
      dataDir,
      existingShares
    });
    roots.set(validated.name, validated);
  }

  return roots;
}

function loadConfig(overrides = {}) {
  const env = { ...process.env, ...overrides };

  const port = Number.parseInt(env.PORT || '3000', 10);
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    throw new Error(`Invalid PORT "${env.PORT}". Set PORT=3000 in .env.`);
  }

  const defaultAdminPort = (port === 3000 || port === 0) ? '3001' : String(port + 500);
  const adminPort = Number.parseInt(env.ADMIN_PORT !== undefined ? String(env.ADMIN_PORT) : defaultAdminPort, 10);
  if (!Number.isInteger(adminPort) || adminPort < 0 || adminPort > 65535) {
    throw new Error(`Invalid ADMIN_PORT "${env.ADMIN_PORT}". Set ADMIN_PORT=3001 in .env.`);
  }

  const rawAdminEnabled = String(env.ADMIN_ENABLED !== undefined ? env.ADMIN_ENABLED : 'true').trim().toLowerCase();
  const adminEnabled = rawAdminEnabled !== 'false' && rawAdminEnabled !== '0' && rawAdminEnabled !== 'no';

  const passwordHash = (env.PASSWORD_HASH || '').trim();
  const hashParts = passwordHash.split(':');
  if (
    hashParts.length !== 2 ||
    !/^[0-9a-fA-F]{32,}$/.test(hashParts[0]) ||
    !/^[0-9a-fA-F]{64,}$/.test(hashParts[1])
  ) {
    throw new Error(
      'PASSWORD_HASH is missing or invalid in .env. Run "npm run set-password" to configure your password.'
    );
  }

  const sessionSecret = (env.SESSION_SECRET || '').trim();
  if (sessionSecret.length < 32) {
    throw new Error(
      'SESSION_SECRET is missing or shorter than 32 characters in .env. Run "npm run set-password" to generate one automatically.'
    );
  }

  const dataDirRaw = (env.DATA_DIR || path.join(os.tmpdir(), 'home-vault-data')).trim();
  const dataDir = path.resolve(dataDirRaw);
  fs.mkdirSync(dataDir, { recursive: true });
  const dataDirReal = fs.realpathSync.native ? fs.realpathSync.native(dataDir) : fs.realpathSync(dataDir);

  const roots = parseStorageRoots(env.STORAGE_ROOTS, dataDirReal);

  for (const root of roots.values()) {
    if (isSameOrSubpath(root.realPath, dataDirReal) || isSameOrSubpath(dataDirReal, root.realPath)) {
      throw new Error(
        `DATA_DIR (${dataDirReal}) must be outside all STORAGE_ROOTS (collides with "${root.name}" at ${root.realPath}). Update DATA_DIR in .env.`
      );
    }
  }

  const maxUploadMb = Number.parseFloat(env.MAX_UPLOAD_MB || '10240');
  const minFreeDiskMb = Number.parseFloat(env.MIN_FREE_DISK_MB || '500');
  const searchMaxEntries = Number.parseInt(env.SEARCH_MAX_ENTRIES || '50000', 10);
  const searchRescanMinutes = Number.parseFloat(env.SEARCH_RESCAN_MINUTES || '15');

  const envPath = (env.ENV_PATH || path.resolve(__dirname, '..', '.env')).trim();

  const mountDirRaw = env.MOUNT_DIR !== undefined
    ? String(env.MOUNT_DIR).trim()
    : (dataDirReal.replace(/[\\/]+$/, '').toLowerCase() === 'c:\\homevaultdata' ? 'C:\\HomeVaultMount' : '');
  const mountDir = mountDirRaw ? path.resolve(mountDirRaw) : null;

  return {
    port,
    adminPort,
    adminEnabled,
    host: '127.0.0.1',
    passwordHash,
    sessionSecret,
    roots,
    dataDir: dataDirReal,
    mountDir,
    envPath,
    maxUploadBytes: Math.floor(maxUploadMb * 1024 * 1024),
    minFreeDiskBytes: Math.floor(minFreeDiskMb * 1024 * 1024),
    searchMaxEntries,
    searchRescanMs: Math.floor(searchRescanMinutes * 60 * 1000)
  };
}

function updateEnvStorageRoots(rootsMap, customEnvPath) {
  const targetEnvPath = customEnvPath || path.resolve(__dirname, '..', '.env');
  const entries = [];
  for (const [name, info] of rootsMap.entries()) {
    entries.push(`${name}=${info.configuredPath}`);
  }
  const rootsLine = `STORAGE_ROOTS=${entries.join(';')}`;

  let lines = [];
  if (fs.existsSync(targetEnvPath)) {
    lines = fs.readFileSync(targetEnvPath, 'utf8').split(/\r?\n/);
  }
  let found = false;
  const newLines = lines.map((line) => {
    if (line.trim().startsWith('STORAGE_ROOTS=')) {
      found = true;
      return rootsLine;
    }
    return line;
  });
  if (!found) {
    newLines.push(rootsLine);
  }
  const tempPath = `${targetEnvPath}.tmp.${crypto.randomUUID()}`;
  fs.writeFileSync(tempPath, newLines.join('\n'), 'utf8');
  fs.renameSync(tempPath, targetEnvPath);
}

module.exports = {
  loadConfig,
  parseStorageRoots,
  validateRootFolder,
  updateEnvStorageRoots,
  isDriveRoot,
  isSameOrSubpath
};
