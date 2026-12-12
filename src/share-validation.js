'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const SHARE_NAME_REGEX = /^[a-zA-Z0-9 _-]+$/;
const SHARE_NAME_MAX_LEN = 40;

const RESERVED_DEVICE_NAMES = new Set([
  'CON', 'PRN', 'AUX', 'NUL',
  'COM1', 'COM2', 'COM3', 'COM4', 'COM5', 'COM6', 'COM7', 'COM8', 'COM9',
  'LPT1', 'LPT2', 'LPT3', 'LPT4', 'LPT5', 'LPT6', 'LPT7', 'LPT8', 'LPT9'
]);

const HIDDEN_BROWSE_FOLDER_NAMES = new Set([
  'windows',
  'program files',
  'program files (x86)',
  'programdata',
  '$recycle.bin',
  'system volume information',
  'appdata',
  'recovery',
  'msocache',
  'perflogs',
  '$winreagent',
  'documents and settings'
]);

function normalizeWinPath(p) {
  if (!p || typeof p !== 'string') return '';
  const resolved = path.resolve(p);
  const root = path.parse(resolved).root;
  if (resolved.toLowerCase() === root.toLowerCase()) {
    return root.toLowerCase();
  }
  return resolved.replace(/[\\/]+$/, '').toLowerCase();
}

function isDriveRoot(normPath) {
  return /^[a-z]:\\$/i.test(normPath);
}

function isSubPath(childNorm, parentNorm) {
  if (!childNorm || !parentNorm) return false;
  if (isDriveRoot(parentNorm)) {
    return childNorm !== parentNorm && childNorm.startsWith(parentNorm);
  }
  return childNorm.startsWith(parentNorm + '\\');
}

function isSameOrSubPath(childNorm, parentNorm) {
  if (!childNorm || !parentNorm) return false;
  return childNorm === parentNorm || isSubPath(childNorm, parentNorm);
}

function validateShareName(name) {
  if (typeof name !== 'string') {
    return { valid: false, error: 'Share display name must be a string.' };
  }
  if (name.includes('\0')) {
    return { valid: false, error: 'Share display name contains invalid null byte.' };
  }
  const trimmed = name.trim();
  if (!trimmed) {
    return { valid: false, error: 'Share display name cannot be empty.' };
  }
  if (trimmed.length > SHARE_NAME_MAX_LEN) {
    return {
      valid: false,
      error: `Share display name "${trimmed}" exceeds maximum length of ${SHARE_NAME_MAX_LEN} characters.`
    };
  }
  if (!SHARE_NAME_REGEX.test(trimmed)) {
    return {
      valid: false,
      error: `Share display name "${trimmed}" is invalid. Use only letters, numbers, spaces, hyphens, and underscores.`
    };
  }
  return { valid: true, name: trimmed };
}

function checkRawPathSyntax(rawPath) {
  if (typeof rawPath !== 'string' || !rawPath.trim()) {
    return 'Folder path must be a non-empty string.';
  }
  if (rawPath.includes('\0')) {
    return 'Folder path contains an invalid null byte.';
  }
  // Reject trailing dots or spaces on the raw string itself before trimming
  if (/[. ]$/.test(rawPath)) {
    return 'Folder path cannot end with a trailing dot or space.';
  }
  const trimmed = rawPath.trim();
  // Reject UNC paths (\\server\share or //server/share or \\?\)
  if (/^(\\\\|\/\/)/.test(trimmed)) {
    return 'UNC network paths are not allowed. Specify a local drive path.';
  }
  // Require absolute drive-letter path (e.g. C:\...)
  if (!/^[a-zA-Z]:[\\/]/.test(trimmed)) {
    return 'Folder path must be an absolute Windows drive path (for example D:\\Vault).';
  }
  // Reject Alternate Data Streams (any colon after drive letter colon at index 1)
  if (trimmed.slice(2).includes(':')) {
    return 'Folder path cannot contain Alternate Data Streams (:).';
  }

  const afterRoot = trimmed.slice(3);
  if (afterRoot) {
    const segments = afterRoot.split(/[\\/]+/).filter(Boolean);
    for (const seg of segments) {
      if (/[. ]$/.test(seg)) {
        return `Path segment "${seg}" cannot have a trailing dot or space.`;
      }
      const base = seg.split('.')[0].toUpperCase();
      if (RESERVED_DEVICE_NAMES.has(base)) {
        return `Path segment "${seg}" is a reserved Windows device name.`;
      }
    }
  }
  return null;
}

function checkSegmentsSafety(absPath) {
  const afterRoot = absPath.slice(3);
  if (!afterRoot) return null;
  const segments = afterRoot.split(/[\\/]+/).filter(Boolean);
  for (const seg of segments) {
    if (/[. ]$/.test(seg)) {
      return `Canonical path segment "${seg}" has a trailing dot or space.`;
    }
    const base = seg.split('.')[0].toUpperCase();
    if (RESERVED_DEVICE_NAMES.has(base)) {
      return `Canonical path segment "${seg}" is a reserved Windows device name.`;
    }
    const lower = seg.toLowerCase();
    if (lower === '$recycle.bin' || lower === 'system volume information') {
      return `Cannot share system directory "${seg}".`;
    }
  }
  return null;
}

function getForbiddenSystemTrees() {
  return [
    process.env.SystemRoot || 'C:\\Windows',
    process.env.ProgramFiles || 'C:\\Program Files',
    process.env['ProgramFiles(x86)'] || 'C:\\Program Files (x86)',
    process.env.ProgramData || 'C:\\ProgramData',
    'C:\\Windows',
    'C:\\Program Files',
    'C:\\Program Files (x86)',
    'C:\\ProgramData',
    'C:\\Recovery',
    'C:\\$Recycle.Bin',
    'C:\\System Volume Information'
  ]
    .filter(Boolean)
    .map(normalizeWinPath);
}

function checkPathAgainstPolicy(normTarget, displayTarget, options = {}) {
  const projectDir = options.projectDir ? normalizeWinPath(options.projectDir) : normalizeWinPath(path.resolve(__dirname, '..'));
  const dataDir = options.dataDir ? normalizeWinPath(options.dataDir) : null;
  let realProjectDir = projectDir;
  try {
    realProjectDir = normalizeWinPath(fs.realpathSync.native(projectDir));
  } catch (_) {}
  let realDataDir = dataDir;
  if (dataDir) {
    try {
      realDataDir = normalizeWinPath(fs.realpathSync.native(dataDir));
    } catch (_) {}
  }

  // 1. Refuse drive roots (C:\, D:\, etc.)
  if (isDriveRoot(normTarget)) {
    return `Target "${displayTarget}" is a drive root. Refusing to start. Create and share a dedicated subfolder instead.`;
  }

  // 2. Refuse C:\Users root and user profile root
  const usersRoot = 'c:\\users';
  if (normTarget === usersRoot) {
    return `Target "${displayTarget}" is the user profile folder. Refusing to start. Create a dedicated subfolder inside your profile instead.`;
  }

  const userProfiles = [os.homedir(), process.env.USERPROFILE]
    .filter(Boolean)
    .map(normalizeWinPath);

  for (const prof of userProfiles) {
    if (normTarget === prof) {
      return `Target "${displayTarget}" is the user profile folder. Refusing to start. Share a specific subfolder instead.`;
    }
  }

  // Refuse other users' profile folders under C:\Users\<other>
  if (isSubPath(normTarget, usersRoot) && userProfiles.length > 0) {
    const isUnderCurrentUser = userProfiles.some((prof) => isSameOrSubPath(normTarget, prof));
    if (!isUnderCurrentUser) {
      return `Target "${displayTarget}" overlaps with a protected user profile directory. Refusing to share.`;
    }
  }

  // Refuse AppData (except os.tmpdir() used by automated test sandboxes)
  const tmpNorm = normalizeWinPath(os.tmpdir());
  let realTmpNorm = tmpNorm;
  try {
    realTmpNorm = normalizeWinPath(fs.realpathSync.native(os.tmpdir()));
  } catch (_) {}

  for (const prof of userProfiles) {
    const appDataNorm = `${prof}\\appdata`;
    if (isSameOrSubPath(normTarget, appDataNorm)) {
      const inTmp = isSameOrSubPath(normTarget, tmpNorm) || isSameOrSubPath(normTarget, realTmpNorm);
      if (!inTmp) {
        return `Target "${displayTarget}" overlaps with a protected AppData directory. Refusing to share.`;
      }
    }
  }

  // 3. Refuse system directories and any child of them
  for (const sysTree of getForbiddenSystemTrees()) {
    if (isSameOrSubPath(normTarget, sysTree)) {
      return `Target "${displayTarget}" overlaps with a protected Windows, Program Files, or ProgramData system directory. Refusing to share.`;
    }
  }

  // 4. Refuse project folder, any parent of it, and any child of it
  for (const proj of new Set([projectDir, realProjectDir].filter(Boolean))) {
    if (isSameOrSubPath(normTarget, proj)) {
      return `Target "${displayTarget}" overlaps with a protected Home Vault application directory. Refusing to share.`;
    }
    if (isSubPath(proj, normTarget)) {
      return `Target "${displayTarget}" overlaps with a protected Home Vault application directory (parent folder). Refusing to share.`;
    }
  }

  // 5. Refuse DATA_DIR, any parent of it, and any child of it
  for (const dd of new Set([dataDir, realDataDir].filter(Boolean))) {
    if (isSameOrSubPath(normTarget, dd)) {
      return `Target "${displayTarget}" overlaps with a protected DATA_DIR directory. Refusing to share.`;
    }
    if (isSubPath(dd, normTarget)) {
      return `Target "${displayTarget}" overlaps with a protected DATA_DIR directory (parent folder). Refusing to share.`;
    }
  }

  return null;
}

function validateSharePath(rawPath, options = {}) {
  const syntaxErr = checkRawPathSyntax(rawPath);
  if (syntaxErr) {
    return { valid: false, error: syntaxErr };
  }

  const trimmed = rawPath.trim();
  const resolved = path.resolve(trimmed);

  const rawSegErr = checkSegmentsSafety(resolved);
  if (rawSegErr) {
    return { valid: false, error: rawSegErr };
  }

  // Check raw resolved path against policy before touching disk further
  const rawPolicyErr = checkPathAgainstPolicy(normalizeWinPath(resolved), resolved, options);
  if (rawPolicyErr) {
    return { valid: false, error: rawPolicyErr };
  }

  if (!fs.existsSync(resolved)) {
    return { valid: false, error: `Folder "${resolved}" does not exist.` };
  }

  let stat;
  try {
    stat = fs.statSync(resolved);
  } catch (err) {
    return { valid: false, error: `Cannot access folder "${resolved}": ${err.message}` };
  }

  if (!stat.isDirectory()) {
    return { valid: false, error: `Path "${resolved}" is not a directory.` };
  }

  let realPath;
  try {
    realPath = fs.realpathSync.native(resolved);
  } catch (err) {
    return { valid: false, error: `Cannot resolve canonical path for "${resolved}": ${err.message}` };
  }

  if (/^(\\\\|\/\/)/.test(realPath) && !realPath.startsWith('\\\\?\\')) {
    return { valid: false, error: 'Folder resolves to a network UNC path, which is not allowed.' };
  }
  if (realPath.startsWith('\\\\?\\')) {
    realPath = realPath.slice(4);
    if (/^UNC\\/i.test(realPath)) {
      return { valid: false, error: 'Folder resolves to a network UNC path, which is not allowed.' };
    }
  }

  const realSegErr = checkSegmentsSafety(realPath);
  if (realSegErr) {
    return { valid: false, error: realSegErr };
  }

  const realPolicyErr = checkPathAgainstPolicy(normalizeWinPath(realPath), realPath, options);
  if (realPolicyErr) {
    return { valid: false, error: realPolicyErr };
  }

  return {
    valid: true,
    configuredPath: resolved,
    realPath
  };
}

function validateCandidateShare(name, rawPath, context = {}) {
  const nameCheck = validateShareName(name);
  if (!nameCheck.valid) {
    return nameCheck;
  }

  const existingShares = Array.isArray(context.existingShares) ? context.existingShares : [];
  const candidateNameLower = nameCheck.name.toLowerCase();

  for (const existing of existingShares) {
    if (existing && typeof existing.name === 'string' && existing.name.toLowerCase() === candidateNameLower) {
      return {
        valid: false,
        error: `A shared folder named "${nameCheck.name}" already exists.`
      };
    }
  }

  const pathCheck = validateSharePath(rawPath, {
    projectDir: context.projectDir,
    dataDir: context.dataDir
  });
  if (!pathCheck.valid) {
    return pathCheck;
  }

  const candRealNorm = normalizeWinPath(pathCheck.realPath);
  const candConfNorm = normalizeWinPath(pathCheck.configuredPath);

  for (const existing of existingShares) {
    if (!existing) continue;
    const exRealNorm = normalizeWinPath(existing.realPath || existing.configuredPath || existing.path);
    const exConfNorm = normalizeWinPath(existing.configuredPath || existing.realPath || existing.path);

    if (candRealNorm === exRealNorm || candConfNorm === exConfNorm) {
      return {
        valid: false,
        error: `This folder is already shared as "${existing.name}".`
      };
    }
    if (isSubPath(candRealNorm, exRealNorm)) {
      return {
        valid: false,
        error: `Cannot share "${pathCheck.realPath}" because it is inside existing shared folder "${existing.name}".`
      };
    }
    if (isSubPath(exRealNorm, candRealNorm)) {
      return {
        valid: false,
        error: `Cannot share "${pathCheck.realPath}" because it contains existing shared folder "${existing.name}".`
      };
    }
  }

  return {
    valid: true,
    name: nameCheck.name,
    configuredPath: pathCheck.configuredPath,
    realPath: pathCheck.realPath
  };
}

function listAvailableDrives() {
  const drives = [];
  for (let code = 67; code <= 90; code++) { // C..Z
    const letter = String.fromCharCode(code);
    const rootPath = `${letter}:\\`;
    try {
      if (fs.existsSync(rootPath)) {
        drives.push({
          name: `${letter}:`,
          path: rootPath,
          type: 'drive'
        });
      }
    } catch (_) {}
  }
  return drives;
}

function isBrowseDeniedForDirectory(normDir, options = {}) {
  // Drive roots and C:\Users and current user profile ARE browsable so the user can pick subfolders inside them,
  // but forbidden system trees, other users' profiles, DATA_DIR, and projectDir are NOT browsable.
  for (const sysTree of getForbiddenSystemTrees()) {
    if (isSameOrSubPath(normDir, sysTree)) {
      return 'Browsing into protected Windows system folders is not allowed.';
    }
  }

  const afterRoot = normDir.slice(3);
  if (afterRoot) {
    const segments = afterRoot.split(/[\\/]+/).filter(Boolean);
    for (const seg of segments) {
      const lower = seg.toLowerCase();
      if (lower === '$recycle.bin' || lower === 'system volume information') {
        return 'Browsing into system folders is not allowed.';
      }
    }
  }

  const usersRoot = 'c:\\users';
  const userProfiles = [os.homedir(), process.env.USERPROFILE]
    .filter(Boolean)
    .map(normalizeWinPath);

  if (isSubPath(normDir, usersRoot) && userProfiles.length > 0) {
    const isUnderCurrentUser = userProfiles.some((prof) => isSameOrSubPath(normDir, prof));
    if (!isUnderCurrentUser) {
      return 'Browsing into another user profile is not allowed.';
    }
  }

  const tmpNorm = normalizeWinPath(os.tmpdir());
  let realTmpNorm = tmpNorm;
  try {
    realTmpNorm = normalizeWinPath(fs.realpathSync.native(os.tmpdir()));
  } catch (_) {}

  for (const prof of userProfiles) {
    const appDataNorm = `${prof}\\appdata`;
    if (isSameOrSubPath(normDir, appDataNorm)) {
      const inTmp = isSameOrSubPath(normDir, tmpNorm) || isSameOrSubPath(normDir, realTmpNorm);
      if (!inTmp) {
        return 'Browsing into AppData is not allowed.';
      }
    }
  }

  const projectDir = options.projectDir ? normalizeWinPath(options.projectDir) : normalizeWinPath(path.resolve(__dirname, '..'));
  if (isSameOrSubPath(normDir, projectDir)) {
    return 'Browsing inside the Home Vault application directory is not allowed.';
  }

  if (options.dataDir) {
    const dataDir = normalizeWinPath(options.dataDir);
    if (isSameOrSubPath(normDir, dataDir)) {
      return 'Browsing inside DATA_DIR is not allowed.';
    }
  }

  return null;
}

function listSafeSubfolders(rawDirPath, options = {}) {
  if (!rawDirPath || typeof rawDirPath !== 'string' || !rawDirPath.trim()) {
    return {
      currentPath: '',
      parentPath: null,
      entries: listAvailableDrives()
    };
  }

  let normalizedInput = rawDirPath.trim();
  if (/^[a-zA-Z]:$/.test(normalizedInput)) {
    normalizedInput = `${normalizedInput}\\`;
  }

  const syntaxErr = checkRawPathSyntax(normalizedInput);
  if (syntaxErr) {
    const err = new Error(syntaxErr);
    err.statusCode = 400;
    throw err;
  }

  const resolved = path.resolve(normalizedInput);
  const rawDeny = isBrowseDeniedForDirectory(normalizeWinPath(resolved), options);
  if (rawDeny) {
    const err = new Error(rawDeny);
    err.statusCode = 403;
    throw err;
  }

  if (!fs.existsSync(resolved)) {
    const err = new Error('Directory does not exist.');
    err.statusCode = 404;
    throw err;
  }

  let stat;
  try {
    stat = fs.statSync(resolved);
  } catch (_) {
    const err = new Error('Cannot access directory.');
    err.statusCode = 403;
    throw err;
  }
  if (!stat.isDirectory()) {
    const err = new Error('Path is not a directory.');
    err.statusCode = 400;
    throw err;
  }

  let realDir;
  try {
    realDir = fs.realpathSync.native(resolved);
  } catch (_) {
    const err = new Error('Cannot resolve directory path.');
    err.statusCode = 403;
    throw err;
  }
  if (realDir.startsWith('\\\\?\\')) {
    realDir = realDir.slice(4);
  }

  const normReal = normalizeWinPath(realDir);
  const realDeny = isBrowseDeniedForDirectory(normReal, options);
  if (realDeny) {
    const err = new Error(realDeny);
    err.statusCode = 403;
    throw err;
  }

  let dirents;
  try {
    dirents = fs.readdirSync(realDir, { withFileTypes: true });
  } catch (_) {
    const err = new Error('Permission denied reading directory.');
    err.statusCode = 403;
    throw err;
  }

  const userProfiles = [os.homedir(), process.env.USERPROFILE]
    .filter(Boolean)
    .map(normalizeWinPath);
  const isBrowsingUsersRoot = normReal === 'c:\\users';

  const entries = [];
  for (const dirent of dirents) {
    // Subfolders ONLY — never files
    if (!dirent.isDirectory()) continue;

    const name = dirent.name;
    const lower = name.toLowerCase();

    // Hide dotfiles/dot-folders and $-prefixed system folders
    if (name.startsWith('.') || name.startsWith('$')) continue;
    if (HIDDEN_BROWSE_FOLDER_NAMES.has(lower)) continue;

    const childFullPath = path.join(realDir, name);
    const normChild = normalizeWinPath(childFullPath);

    if (isBrowsingUsersRoot && userProfiles.length > 0) {
      if (!userProfiles.includes(normChild)) {
        continue;
      }
    }

    if (isBrowseDeniedForDirectory(normChild, options)) {
      continue;
    }

    // Also resolve child realpath in case it is a junction to a forbidden directory
    let childReal;
    try {
      childReal = fs.realpathSync.native(childFullPath);
      if (childReal.startsWith('\\\\?\\')) childReal = childReal.slice(4);
    } catch (_) {
      continue;
    }
    if (isBrowseDeniedForDirectory(normalizeWinPath(childReal), options)) {
      continue;
    }

    entries.push({
      name,
      path: childFullPath,
      type: 'folder'
    });
  }

  entries.sort((a, b) => a.name.localeCompare(b.name, undefined, { numeric: true, sensitivity: 'base' }));

  const parsed = path.parse(realDir);
  const parentPath = normalizeWinPath(realDir) === normalizeWinPath(parsed.root)
    ? ''
    : path.dirname(realDir);

  return {
    currentPath: realDir,
    parentPath,
    entries
  };
}

// Mutex lock for serializing .env writes across concurrent requests
let envMutexPromise = Promise.resolve();
let historySeq = 0;

function withEnvLock(fn) {
  const next = envMutexPromise.then(() => fn(), () => fn());
  envMutexPromise = next.catch(() => {});
  return next;
}

function serializeStorageRoots(rootsMap) {
  const parts = [];
  for (const [name, info] of rootsMap.entries()) {
    const p = info.configuredPath || info.realPath;
    parts.push(`${name}|${p}`);
  }
  return parts.join(';');
}

function saveEnvHistoryBackup(envPath, dataDir) {
  if (!dataDir || !fs.existsSync(envPath)) return;
  const historyDir = path.join(dataDir, 'env-history');
  fs.mkdirSync(historyDir, { recursive: true });

  historySeq = (historySeq + 1) % 100000;
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const backupName = `env-${stamp}-${String(historySeq).padStart(5, '0')}.bak`;
  const backupPath = path.join(historyDir, backupName);

  fs.copyFileSync(envPath, backupPath);
  try {
    fs.chmodSync(backupPath, 0o600);
  } catch (_) {}

  // Keep only the newest 5 versions
  const files = fs
    .readdirSync(historyDir)
    .filter((f) => f.startsWith('env-') && f.endsWith('.bak'))
    .sort();

  while (files.length > 5) {
    const oldest = files.shift();
    try {
      fs.unlinkSync(path.join(historyDir, oldest));
    } catch (_) {}
  }
}

function writeStorageRootsToEnvSync(envPath, dataDir, rootsMap) {
  const newRootsValue = serializeStorageRoots(rootsMap);
  let lines = [];
  if (fs.existsSync(envPath)) {
    saveEnvHistoryBackup(envPath, dataDir);
    const content = fs.readFileSync(envPath, 'utf8');
    lines = content.split(/\r?\n/);
  }

  let updated = false;
  const outLines = lines.map((line) => {
    if (/^\s*STORAGE_ROOTS\s*=/.test(line)) {
      updated = true;
      return `STORAGE_ROOTS=${newRootsValue}`;
    }
    return line;
  });

  if (!updated) {
    outLines.push(`STORAGE_ROOTS=${newRootsValue}`);
  }

  const finalText = outLines.join('\r\n');
  const tmpFile = `${envPath}.${process.pid}.${Date.now()}.${Math.random().toString(16).slice(2)}.tmp`;
  fs.writeFileSync(tmpFile, finalText, { encoding: 'utf8', mode: 0o600 });
  try {
    fs.renameSync(tmpFile, envPath);
  } catch (_) {
    fs.copyFileSync(tmpFile, envPath);
    try {
      fs.unlinkSync(tmpFile);
    } catch (_) {}
  }
}

module.exports = {
  SHARE_NAME_REGEX,
  SHARE_NAME_MAX_LEN,
  normalizeWinPath,
  isDriveRoot,
  isSubPath,
  isSameOrSubPath,
  validateShareName,
  validateSharePath,
  validateCandidateShare,
  listAvailableDrives,
  listSafeSubfolders,
  withEnvLock,
  serializeStorageRoots,
  writeStorageRootsToEnvSync
};
