'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { PathSecurityError, resolveSafePath } = require('./paths');

const MAX_PINS = 24;

function getPinsFilePath(dataDir) {
  return path.join(dataDir, 'pinned-folders.json');
}

function normalizeRelPath(raw) {
  return String(raw || '').replace(/\\/g, '/').replace(/^\/+|\/+$/g, '');
}

function readRawPins(dataDir) {
  const filePath = getPinsFilePath(dataDir);
  if (!fs.existsSync(filePath)) {
    return [];
  }
  try {
    const raw = fs.readFileSync(filePath, 'utf8');
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch (_) {
    return [];
  }
}

function writeRawPins(dataDir, pins) {
  const filePath = getPinsFilePath(dataDir);
  const tmpPath = `${filePath}.tmp-${process.pid}-${Date.now()}`;
  fs.writeFileSync(tmpPath, JSON.stringify(pins, null, 2), 'utf8');
  fs.renameSync(tmpPath, filePath);
}

function listPins(dataDir, roots) {
  const rawList = readRawPins(dataDir);
  const seen = new Set();
  const valid = [];

  for (const entry of rawList) {
    if (!entry || typeof entry !== 'object') continue;
    const rootName = typeof entry.root === 'string' ? entry.root.trim() : '';
    const rawRel = typeof entry.path === 'string' ? entry.path : '';
    if (!rootName) continue;

    let resolved;
    try {
      resolved = resolveSafePath(roots, rootName, rawRel, { mustExist: true });
      const stat = fs.statSync(resolved.absPath);
      if (!stat.isDirectory()) continue;
    } catch (_) {
      continue;
    }

    const dedupeKey = `${rootName.toLowerCase()}:${resolved.relPath.toLowerCase()}`;
    if (seen.has(dedupeKey)) continue;
    seen.add(dedupeKey);

    const displayName = resolved.segments.length > 0
      ? resolved.segments[resolved.segments.length - 1]
      : rootName;

    valid.push({
      root: rootName,
      path: resolved.relPath,
      name: displayName,
      createdAt: Number(entry.createdAt) || Date.now()
    });
  }

  return valid;
}

function addPin(dataDir, roots, rootName, relPath = '') {
  if (typeof rootName !== 'string' || !rootName.trim()) {
    throw new PathSecurityError('Invalid pin target', 400);
  }
  if (relPath !== undefined && typeof relPath !== 'string') {
    throw new PathSecurityError('Invalid pin target', 400);
  }

  const trimmedRoot = rootName.trim();
  const resolved = resolveSafePath(roots, trimmedRoot, relPath || '', { mustExist: true });
  const stat = fs.statSync(resolved.absPath);
  if (!stat.isDirectory()) {
    throw new PathSecurityError('Only folders can be pinned', 400);
  }

  const current = listPins(dataDir, roots);
  const targetKey = `${trimmedRoot.toLowerCase()}:${resolved.relPath.toLowerCase()}`;
  if (current.some((p) => `${p.root.toLowerCase()}:${p.path.toLowerCase()}` === targetKey)) {
    return current;
  }

  if (current.length >= MAX_PINS) {
    throw new PathSecurityError(`Maximum of ${MAX_PINS} pinned folders reached`, 400);
  }

  const displayName = resolved.segments.length > 0
    ? resolved.segments[resolved.segments.length - 1]
    : trimmedRoot;

  const updated = current.concat([
    {
      root: trimmedRoot,
      path: resolved.relPath,
      name: displayName,
      createdAt: Date.now()
    }
  ]);

  writeRawPins(dataDir, updated);
  return updated;
}

function removePin(dataDir, roots, rootName, relPath = '') {
  if (typeof rootName !== 'string' || !rootName.trim()) {
    throw new PathSecurityError('Invalid pin target', 400);
  }
  if (relPath !== undefined && typeof relPath !== 'string') {
    throw new PathSecurityError('Invalid pin target', 400);
  }

  const rootLower = rootName.trim().toLowerCase();
  const normTargetLower = normalizeRelPath(relPath || '').toLowerCase();
  const current = listPins(dataDir, roots);

  const remaining = current.filter((p) => {
    return !(
      p.root.toLowerCase() === rootLower &&
      normalizeRelPath(p.path).toLowerCase() === normTargetLower
    );
  });

  if (remaining.length !== current.length || fs.existsSync(getPinsFilePath(dataDir))) {
    writeRawPins(dataDir, remaining);
  }

  return remaining;
}

module.exports = {
  MAX_PINS,
  listPins,
  addPin,
  removePin
};
