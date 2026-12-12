'use strict';

const fs = require('node:fs');
const path = require('node:path');

function normalizeWinPath(p) {
  return path.resolve(String(p || '')).replace(/[\\/]+$/, '').toLowerCase();
}

function removeJunctionSafe(linkPath) {
  const lstat = fs.lstatSync(linkPath);
  if (!lstat.isSymbolicLink()) {
    throw new Error(`Refusing to remove non-junction entry: ${linkPath}`);
  }
  try {
    fs.unlinkSync(linkPath);
  } catch (_) {
    fs.rmdirSync(linkPath);
  }
}

/**
 * Synchronizes NTFS directory junctions inside `mountDir` to match `rootsMap`.
 * - Creates/updates one `'junction'` per entry in `rootsMap` (`name -> info.realPath`).
 * - Removes stale junctions in `mountDir` no longer present in `rootsMap`.
 * - Never modifies or deletes non-junction files or real directories.
 */
function syncMountJunctions(rootsMap, mountDir, logger = null) {
  const summary = {
    mountDir: mountDir ? path.resolve(mountDir) : null,
    synced: [],
    removed: [],
    skippedNonJunctions: [],
    errors: []
  };

  if (!mountDir) {
    return summary;
  }

  const resolvedMountDir = path.resolve(mountDir);
  fs.mkdirSync(resolvedMountDir, { recursive: true });

  // Build desired map keyed by lowercase name for Windows case-insensitive NTFS matching
  const desiredByLower = new Map();
  if (rootsMap && typeof rootsMap.entries === 'function') {
    for (const [rawName, info] of rootsMap.entries()) {
      const name = String(rawName || '').trim();
      if (!name || /[\\/:*?"<>|]/.test(name) || name === '.' || name === '..') {
        continue;
      }
      const targetPath = info && (info.realPath || info.configuredPath);
      if (!targetPath) continue;
      if (normalizeWinPath(targetPath) === normalizeWinPath(resolvedMountDir)) continue;
      desiredByLower.set(name.toLowerCase(), {
        name,
        targetPath: path.resolve(targetPath)
      });
    }
  }

  // 1. Inspect existing entries in mountDir: remove stale junctions or mismatched junctions
  const existingEntries = fs.readdirSync(resolvedMountDir);
  const upToDateLower = new Set();

  for (const entryName of existingEntries) {
    const entryPath = path.join(resolvedMountDir, entryName);
    if (path.dirname(entryPath) !== resolvedMountDir) continue;

    let lstat;
    try {
      lstat = fs.lstatSync(entryPath);
    } catch (err) {
      summary.errors.push(`lstat failed for ${entryName}: ${err.message}`);
      continue;
    }

    if (!lstat.isSymbolicLink()) {
      summary.skippedNonJunctions.push(entryName);
      if (logger && typeof logger.warn === 'function') {
        logger.warn('Skipping non-junction entry in HomeVaultMount', { entry: entryName });
      }
      continue;
    }

    const lower = entryName.toLowerCase();
    const desired = desiredByLower.get(lower);

    if (!desired) {
      try {
        removeJunctionSafe(entryPath);
        summary.removed.push(entryName);
      } catch (err) {
        summary.errors.push(`Failed to remove stale junction ${entryName}: ${err.message}`);
      }
      continue;
    }

    // Check if exact casing and target path already match
    let currentTargetNorm = null;
    try {
      const realTarget = fs.realpathSync.native ? fs.realpathSync.native(entryPath) : fs.realpathSync(entryPath);
      currentTargetNorm = normalizeWinPath(realTarget);
    } catch (_) {
      // Broken/dangling junction -> recreate
      currentTargetNorm = null;
    }

    const desiredTargetNorm = normalizeWinPath(desired.targetPath);
    if (entryName === desired.name && currentTargetNorm === desiredTargetNorm) {
      upToDateLower.add(lower);
      summary.synced.push({ name: desired.name, target: desired.targetPath, updated: false });
      continue;
    }

    try {
      removeJunctionSafe(entryPath);
    } catch (err) {
      summary.errors.push(`Failed to replace junction ${entryName}: ${err.message}`);
    }
  }

  // 2. Create missing or updated junctions
  for (const [lower, desired] of desiredByLower.entries()) {
    if (upToDateLower.has(lower)) continue;

    const linkPath = path.join(resolvedMountDir, desired.name);
    if (path.dirname(linkPath) !== resolvedMountDir) continue;

    let hasExisting = false;
    try {
      fs.lstatSync(linkPath);
      hasExisting = true;
    } catch (_) {
      hasExisting = false;
    }
    if (hasExisting) {
      // Only possible if a non-junction collided with a share name
      summary.errors.push(`Cannot create junction "${desired.name}": non-junction entry already exists`);
      continue;
    }

    try {
      fs.symlinkSync(desired.targetPath, linkPath, 'junction');
      summary.synced.push({ name: desired.name, target: desired.targetPath, updated: true });
    } catch (err) {
      summary.errors.push(`Failed to create junction "${desired.name}" -> "${desired.targetPath}": ${err.message}`);
      if (logger && typeof logger.error === 'function') {
        logger.error(`Failed to create mount junction for ${desired.name}`, err);
      }
    }
  }

  return summary;
}

module.exports = {
  syncMountJunctions
};
