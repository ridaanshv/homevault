'use strict';

const fs = require('node:fs');
const path = require('node:path');

const MAX_FULL_PATH_LENGTH = 240;
const MAX_SEGMENT_LENGTH = 200;

const WINDOWS_RESERVED_REGEX = /^(con|prn|aux|nul|com[1-9\u00b9\u00b2\u00b3]|lpt[1-9\u00b9\u00b2\u00b3])(\..*)?$/i;
const INVALID_CHARS_REGEX = /[<>:"/\\|?*\x00-\x1f]/;
const ENCODED_TRAVERSAL_REGEX = /%(2e|2f|5c|00|25)/i;
const BIDI_AND_ZERO_WIDTH_REGEX = /[\u200e\u200f\u202a-\u202e\u2066-\u2069\u200b-\u200d\u2060\ufeff]/;

const HIDDEN_SYSTEM_NAMES = new Set([
  '$recycle.bin',
  'system volume information',
  '.trash'
]);

class PathSecurityError extends Error {
  constructor(message, statusCode = 400) {
    super(message);
    this.name = 'PathSecurityError';
    this.statusCode = statusCode;
  }
}

function isHiddenEntry(name) {
  if (!name || typeof name !== 'string') return true;
  const trimmed = name.trim();
  if (!trimmed) return true;
  if (trimmed.startsWith('.')) return true;
  if (HIDDEN_SYSTEM_NAMES.has(trimmed.toLowerCase())) return true;
  return false;
}

function validateSegment(segment, allowTrashSegment = false) {
  if (!segment || typeof segment !== 'string') {
    throw new PathSecurityError('Invalid path segment');
  }
  if (segment.length > MAX_SEGMENT_LENGTH) {
    throw new PathSecurityError('Path segment exceeds maximum length');
  }
  if (segment === '.' || segment === '..') {
    throw new PathSecurityError('Dot segments are not allowed');
  }
  if (segment.includes('\0') || ENCODED_TRAVERSAL_REGEX.test(segment)) {
    throw new PathSecurityError('Encoded traversal or null byte detected');
  }
  if (segment.includes(':')) {
    throw new PathSecurityError('Alternate data streams and colons are forbidden');
  }
  if (INVALID_CHARS_REGEX.test(segment)) {
    throw new PathSecurityError('Invalid characters in path segment');
  }
  if (segment.endsWith('.') || segment.endsWith(' ')) {
    throw new PathSecurityError('Path segment cannot end with a dot or space');
  }
  if (WINDOWS_RESERVED_REGEX.test(segment)) {
    throw new PathSecurityError('Windows reserved device names are forbidden');
  }
  if (BIDI_AND_ZERO_WIDTH_REGEX.test(segment)) {
    throw new PathSecurityError('Bidi control and zero-width characters are forbidden in path segment');
  }
  if (allowTrashSegment && segment === '.trash') {
    return;
  }
  if (isHiddenEntry(segment)) {
    throw new PathSecurityError('Hidden or system files cannot be accessed');
  }
}

function realpathNative(targetPath) {
  return fs.realpathSync.native ? fs.realpathSync.native(targetPath) : fs.realpathSync(targetPath);
}

function isStrictlyInsideOrEqual(rootRealPath, candidateRealPath) {
  const normRoot = rootRealPath.replace(/[\\/]+$/, '');
  const normCand = candidateRealPath.replace(/[\\/]+$/, '');
  const rootCmp = process.platform === 'win32' ? normRoot.toLowerCase() : normRoot;
  const candCmp = process.platform === 'win32' ? normCand.toLowerCase() : normCand;

  if (candCmp === rootCmp) return true;
  const prefix = rootCmp + path.sep;
  return candCmp.startsWith(prefix);
}

/**
 * Single path-resolution gatekeeper used by every filesystem operation.
 * Normalizes input, maps to a configured root, checks every segment and ancestor
 * via lstatSync + realpathSync, and verifies the resolved target cannot escape rootRealPath.
 */
function resolveSafePath(roots, rootName, relPath = '', options = {}) {
  const { mustExist = false, allowTrashInternal = false } = options;

  if (!rootName || typeof rootName !== 'string' || !roots.has(rootName)) {
    throw new PathSecurityError('Unknown storage root', 404);
  }
  if (typeof relPath !== 'string') {
    throw new PathSecurityError('Invalid relative path', 400);
  }
  if (relPath.includes('\0') || ENCODED_TRAVERSAL_REGEX.test(relPath)) {
    throw new PathSecurityError('Null bytes or encoded traversal forbidden', 400);
  }
  if (relPath.includes(':')) {
    throw new PathSecurityError('Colon or alternate data stream forbidden', 400);
  }
  if (
    relPath.startsWith('/') ||
    relPath.startsWith('\\') ||
    path.isAbsolute(relPath)
  ) {
    throw new PathSecurityError('Absolute or UNC paths are forbidden', 400);
  }

  const rootInfo = roots.get(rootName);
  const rootRealPath = realpathNative(rootInfo.realPath);

  const rawSegments = relPath === '' ? [] : relPath.split(/[\\/]/);
  const segments = [];

  for (let i = 0; i < rawSegments.length; i++) {
    const seg = rawSegments[i];
    if (seg === '' && rawSegments.length > 1) {
      throw new PathSecurityError('Empty path segment forbidden', 400);
    }
    const allowTrashHere = allowTrashInternal && i === 0 && seg === '.trash';
    validateSegment(seg, allowTrashHere);
    segments.push(seg);
  }

  const joinedPath = segments.length === 0
    ? rootRealPath
    : path.join(rootRealPath, ...segments);

  if (joinedPath.length > MAX_FULL_PATH_LENGTH) {
    throw new PathSecurityError('Path exceeds maximum length limit', 400);
  }

  const normalizedJoined = path.normalize(joinedPath);
  if (!isStrictlyInsideOrEqual(rootRealPath, normalizedJoined)) {
    throw new PathSecurityError('Resolved path escapes root boundary', 400);
  }

  // Walk each segment from rootRealPath downward to inspect symlinks/junctions and realpaths.
  let currentPath = rootRealPath;
  let exists = true;

  for (let i = 0; i < segments.length; i++) {
    currentPath = path.join(currentPath, segments[i]);
    let lstat;
    try {
      lstat = fs.lstatSync(currentPath);
    } catch (err) {
      if (err && err.code === 'ENOENT') {
        exists = false;
        break;
      }
      throw new PathSecurityError('Cannot access path', 400);
    }

    let currentReal;
    try {
      currentReal = realpathNative(currentPath);
    } catch (_) {
      throw new PathSecurityError('Broken symlink or inaccessible target', 400);
    }

    if (!isStrictlyInsideOrEqual(rootRealPath, currentReal)) {
      throw new PathSecurityError('Symlink or junction points outside storage root', 400);
    }

    const relFromRoot = path.relative(rootRealPath, currentReal);
    if (relFromRoot && relFromRoot !== '.') {
      const canSegs = relFromRoot.split(/[\\/]/).filter(Boolean);
      for (let j = 0; j < canSegs.length; j++) {
        const canSeg = canSegs[j];
        const isTrashAllowed = allowTrashInternal && j === 0 && canSeg === '.trash';
        if (!isTrashAllowed && isHiddenEntry(canSeg)) {
          throw new PathSecurityError('Hidden or system files cannot be accessed', 400);
        }
      }
    }

    // Also block reparse points/symlinks directly if they redirect outside the expected parent
    if (lstat.isSymbolicLink()) {
      if (!isStrictlyInsideOrEqual(rootRealPath, currentReal)) {
        throw new PathSecurityError('Symbolic link escape blocked', 400);
      }
    }
  }

  if (mustExist && !exists) {
    throw new PathSecurityError('File or folder not found', 404);
  }

  const finalRealPath = exists ? realpathNative(normalizedJoined) : normalizedJoined;
  if (!isStrictlyInsideOrEqual(rootRealPath, finalRealPath)) {
    throw new PathSecurityError('Target path escapes storage root', 400);
  }

  if (exists) {
    const finalRel = path.relative(rootRealPath, finalRealPath);
    if (finalRel && finalRel !== '.') {
      const canSegs = finalRel.split(/[\\/]/).filter(Boolean);
      for (let j = 0; j < canSegs.length; j++) {
        const canSeg = canSegs[j];
        const isTrashAllowed = allowTrashInternal && j === 0 && canSeg === '.trash';
        if (!isTrashAllowed && isHiddenEntry(canSeg)) {
          throw new PathSecurityError('Hidden or system files cannot be accessed', 400);
        }
      }
    }
  }

  return {
    rootName,
    rootRealPath,
    relPath: segments.join('/'),
    segments,
    absPath: finalRealPath,
    exists
  };
}

function sanitizeFileName(rawName) {
  if (!rawName || typeof rawName !== 'string') {
    throw new PathSecurityError('Invalid file name', 400);
  }
  if (rawName.includes('\0') || rawName.includes('/') || rawName.includes('\\') || rawName.includes(':')) {
    throw new PathSecurityError('Invalid characters in file name', 400);
  }
  let cleaned = rawName
    .replace(/[\u200e\u200f\u202a-\u202e\u2066-\u2069\u200b-\u200d\u2060\ufeff]/g, '')
    .replace(/[<>:"/\\|?*\x00-\x1f]/g, '_')
    .replace(/[. ]+$/g, '')
    .trim();

  if (!cleaned || cleaned === '.' || cleaned === '..' || cleaned.startsWith('.')) {
    throw new PathSecurityError('File name is hidden or invalid', 400);
  }
  if (WINDOWS_RESERVED_REGEX.test(cleaned)) {
    throw new PathSecurityError('Windows reserved file name is forbidden', 400);
  }
  if (HIDDEN_SYSTEM_NAMES.has(cleaned.toLowerCase())) {
    throw new PathSecurityError('Protected system file name is forbidden', 400);
  }
  if (cleaned.length > MAX_SEGMENT_LENGTH) {
    const ext = path.extname(cleaned).slice(0, 20);
    const stem = path.basename(cleaned, path.extname(cleaned)).slice(0, MAX_SEGMENT_LENGTH - ext.length - 1);
    cleaned = `${stem}${ext}`;
  }
  validateSegment(cleaned, false);
  return cleaned;
}

/**
 * Computes a collision-free filename inside dirAbsPath using "name (1).ext" pattern.
 */
function getAvailableTargetPath(roots, rootName, parentRelPath, desiredName, options = {}) {
  const safeName = sanitizeFileName(desiredName);
  const parentResolved = resolveSafePath(roots, rootName, parentRelPath, {
    mustExist: true,
    allowTrashInternal: Boolean(options.allowTrashInternal)
  });

  const ext = path.extname(safeName);
  const stem = path.basename(safeName, ext);

  let attempt = 0;
  while (attempt < 10000) {
    const candidateName = attempt === 0 ? safeName : `${stem} (${attempt})${ext}`;
    const candidateRel = parentResolved.relPath
      ? `${parentResolved.relPath}/${candidateName}`
      : candidateName;
    const candidateResolved = resolveSafePath(roots, rootName, candidateRel, {
      mustExist: false,
      allowTrashInternal: Boolean(options.allowTrashInternal)
    });
    if (!candidateResolved.exists) {
      return {
        fileName: candidateName,
        relPath: candidateResolved.relPath,
        absPath: candidateResolved.absPath
      };
    }
    attempt++;
  }
  throw new PathSecurityError('Too many file name collisions', 409);
}

module.exports = {
  PathSecurityError,
  resolveSafePath,
  validateSegment,
  isHiddenEntry,
  sanitizeFileName,
  getAvailableTargetPath
};
