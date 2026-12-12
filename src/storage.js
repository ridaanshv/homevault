'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const {
  PathSecurityError,
  resolveSafePath,
  isHiddenEntry,
  sanitizeFileName,
  getAvailableTargetPath
} = require('./paths');

const MAX_TEXT_EDIT_BYTES = 2 * 1024 * 1024;

const INLINE_IMAGE_MIMES = new Map([
  ['.jpg', 'image/jpeg'],
  ['.jpeg', 'image/jpeg'],
  ['.png', 'image/png'],
  ['.gif', 'image/gif'],
  ['.webp', 'image/webp'],
  ['.bmp', 'image/bmp'],
  ['.avif', 'image/avif']
]);

const INLINE_VIDEO_MIMES = new Map([
  ['.mp4', 'video/mp4'],
  ['.webm', 'video/webm'],
  ['.ogv', 'video/ogg'],
  ['.mov', 'video/quicktime'],
  ['.m4v', 'video/mp4']
]);

const INLINE_AUDIO_MIMES = new Map([
  ['.mp3', 'audio/mpeg'],
  ['.wav', 'audio/wav'],
  ['.ogg', 'audio/ogg'],
  ['.m4a', 'audio/mp4'],
  ['.aac', 'audio/aac'],
  ['.flac', 'audio/flac']
]);

const INLINE_TEXT_EXTENSIONS = new Set([
  '.txt',
  '.md',
  '.json',
  '.csv',
  '.log',
  '.yml',
  '.yaml',
  '.ini',
  '.conf',
  '.toml'
]);

const EDITABLE_CODE_EXTENSIONS = new Set([
  ...INLINE_TEXT_EXTENSIONS,
  '.js',
  '.mjs',
  '.cjs',
  '.ts',
  '.jsx',
  '.tsx',
  '.py',
  '.go',
  '.rs',
  '.java',
  '.c',
  '.cpp',
  '.h',
  '.cs',
  '.sh',
  '.ps1',
  '.bat',
  '.cmd',
  '.sql',
  '.css',
  '.html',
  '.htm',
  '.xml'
]);

/**
 * Classifies a file extension for preview, inline rendering, and text editing.
 * Security rule: Only raster images (never SVG), video, audio, PDF, and plain text
 * may render inline. HTML, SVG, JS, and all other files are forced to attachment + application/octet-stream.
 */
function classifyFile(fileName) {
  const ext = path.extname(String(fileName || '')).toLowerCase();

  if (INLINE_IMAGE_MIMES.has(ext)) {
    return {
      category: 'image',
      inlineAllowed: true,
      inlineMime: INLINE_IMAGE_MIMES.get(ext),
      editableText: false
    };
  }
  if (INLINE_VIDEO_MIMES.has(ext)) {
    return {
      category: 'video',
      inlineAllowed: true,
      inlineMime: INLINE_VIDEO_MIMES.get(ext),
      editableText: false
    };
  }
  if (INLINE_AUDIO_MIMES.has(ext)) {
    return {
      category: 'audio',
      inlineAllowed: true,
      inlineMime: INLINE_AUDIO_MIMES.get(ext),
      editableText: false
    };
  }
  if (ext === '.pdf') {
    return {
      category: 'pdf',
      inlineAllowed: true,
      inlineMime: 'application/pdf',
      editableText: false
    };
  }
  if (INLINE_TEXT_EXTENSIONS.has(ext)) {
    return {
      category: 'text',
      inlineAllowed: true,
      inlineMime: 'text/plain; charset=utf-8',
      editableText: true
    };
  }

  return {
    category: EDITABLE_CODE_EXTENSIONS.has(ext) ? 'text' : 'binary',
    inlineAllowed: false,
    inlineMime: 'application/octet-stream',
    editableText: EDITABLE_CODE_EXTENSIONS.has(ext)
  };
}

function getDiskSpace(rootRealPath) {
  try {
    const statfs = fs.statfsSync(rootRealPath);
    const freeBytes = Number(statfs.bavail) * Number(statfs.bsize);
    const totalBytes = Number(statfs.blocks) * Number(statfs.bsize);
    return { freeBytes, totalBytes };
  } catch (_) {
    return { freeBytes: Number.MAX_SAFE_INTEGER, totalBytes: Number.MAX_SAFE_INTEGER };
  }
}

function assertFreeDiskSpace(rootRealPath, neededBytes, minFreeDiskBytes) {
  const { freeBytes } = getDiskSpace(rootRealPath);
  if (freeBytes - neededBytes < minFreeDiskBytes) {
    throw new PathSecurityError('Insufficient free disk space on drive', 507);
  }
}

function listDirectory(roots, rootName, relPath = '', sortBy = 'name', sortDir = 'asc') {
  const dirResolved = resolveSafePath(roots, rootName, relPath, { mustExist: true });
  const dirStat = fs.statSync(dirResolved.absPath);
  if (!dirStat.isDirectory()) {
    throw new PathSecurityError('Path is not a directory', 400);
  }

  const dirents = fs.readdirSync(dirResolved.absPath, { withFileTypes: true });
  const items = [];

  for (const dirent of dirents) {
    if (isHiddenEntry(dirent.name)) continue;

    const childRel = dirResolved.relPath
      ? `${dirResolved.relPath}/${dirent.name}`
      : dirent.name;

    let childResolved;
    try {
      childResolved = resolveSafePath(roots, rootName, childRel, { mustExist: true });
    } catch (_) {
      // Skip any entry that fails security validation or is a symlink escaping the root.
      continue;
    }

    let stat;
    try {
      stat = fs.statSync(childResolved.absPath);
    } catch (_) {
      continue;
    }

    const isDirectory = stat.isDirectory();
    const classification = isDirectory
      ? { category: 'folder', inlineAllowed: false, editableText: false }
      : classifyFile(dirent.name);

    items.push({
      name: dirent.name,
      relPath: childResolved.relPath,
      root: rootName,
      isDirectory,
      size: isDirectory ? 0 : stat.size,
      mtimeMs: Math.floor(stat.mtimeMs),
      category: classification.category,
      inlineAllowed: classification.inlineAllowed,
      editableText: classification.editableText && stat.size <= MAX_TEXT_EDIT_BYTES
    });
  }

  const dirFactor = sortDir === 'desc' ? -1 : 1;
  items.sort((a, b) => {
    if (a.isDirectory !== b.isDirectory) {
      return a.isDirectory ? -1 : 1;
    }
    if (sortBy === 'size') {
      if (a.size !== b.size) return (a.size - b.size) * dirFactor;
    } else if (sortBy === 'date') {
      if (a.mtimeMs !== b.mtimeMs) return (a.mtimeMs - b.mtimeMs) * dirFactor;
    }
    return a.name.localeCompare(b.name, undefined, { numeric: true, sensitivity: 'base' }) * dirFactor;
  });

  return {
    root: rootName,
    relPath: dirResolved.relPath,
    items
  };
}

function ensureDirectoryChain(roots, rootName, relDirPath) {
  if (!relDirPath) {
    return resolveSafePath(roots, rootName, '', { mustExist: true });
  }
  const resolved = resolveSafePath(roots, rootName, relDirPath, { mustExist: false });
  let accum = '';
  for (const seg of resolved.segments) {
    accum = accum ? `${accum}/${seg}` : seg;
    const step = resolveSafePath(roots, rootName, accum, { mustExist: false });
    if (!step.exists) {
      fs.mkdirSync(step.absPath);
    } else {
      const st = fs.statSync(step.absPath);
      if (!st.isDirectory()) {
        throw new PathSecurityError('A file exists where a folder is required', 409);
      }
    }
  }
  return resolveSafePath(roots, rootName, relDirPath, { mustExist: true });
}

function createFolder(roots, rootName, parentRelPath, rawFolderName, logger) {
  const safeName = sanitizeFileName(rawFolderName);
  const parentResolved = resolveSafePath(roots, rootName, parentRelPath, { mustExist: true });
  if (!fs.statSync(parentResolved.absPath).isDirectory()) {
    throw new PathSecurityError('Parent path is not a folder', 400);
  }

  const targetRel = parentResolved.relPath ? `${parentResolved.relPath}/${safeName}` : safeName;
  const targetResolved = resolveSafePath(roots, rootName, targetRel, { mustExist: false });
  if (targetResolved.exists) {
    throw new PathSecurityError('A file or folder with that name already exists', 409);
  }

  fs.mkdirSync(targetResolved.absPath);
  logger.audit('mkdir', { root: rootName, relPath: targetResolved.relPath });

  return {
    name: safeName,
    relPath: targetResolved.relPath,
    root: rootName
  };
}

function renameEntry(roots, rootName, relPath, rawNewName, logger) {
  if (!relPath) {
    throw new PathSecurityError('Cannot rename root directory', 400);
  }
  const srcResolved = resolveSafePath(roots, rootName, relPath, { mustExist: true });
  const safeNewName = sanitizeFileName(rawNewName);

  const parentSegments = srcResolved.segments.slice(0, -1);
  const parentRel = parentSegments.join('/');
  const destRel = parentRel ? `${parentRel}/${safeNewName}` : safeNewName;
  const destResolved = resolveSafePath(roots, rootName, destRel, { mustExist: false });

  if (destResolved.exists) {
    throw new PathSecurityError('A file or folder with that name already exists', 409);
  }

  fs.renameSync(srcResolved.absPath, destResolved.absPath);
  logger.audit('rename', {
    root: rootName,
    from: srcResolved.relPath,
    to: destResolved.relPath
  });

  return {
    root: rootName,
    oldRelPath: srcResolved.relPath,
    newRelPath: destResolved.relPath,
    name: safeNewName
  };
}

function moveSingleEntry(roots, srcRoot, srcRelPath, destRoot, destFolderRelPath, logger) {
  if (!srcRelPath) {
    throw new PathSecurityError('Cannot move root directory', 400);
  }
  const srcResolved = resolveSafePath(roots, srcRoot, srcRelPath, { mustExist: true });
  const destFolderResolved = resolveSafePath(roots, destRoot, destFolderRelPath || '', { mustExist: true });

  if (!fs.statSync(destFolderResolved.absPath).isDirectory()) {
    throw new PathSecurityError('Destination is not a folder', 400);
  }

  const itemName = srcResolved.segments[srcResolved.segments.length - 1];
  const destTargetRel = destFolderResolved.relPath
    ? `${destFolderResolved.relPath}/${itemName}`
    : itemName;
  const destTargetResolved = resolveSafePath(roots, destRoot, destTargetRel, { mustExist: false });

  if (srcRoot === destRoot) {
    if (srcResolved.relPath === destTargetResolved.relPath) {
      throw new PathSecurityError('Source and destination are identical', 400);
    }
    if (destTargetResolved.relPath.startsWith(srcResolved.relPath + '/')) {
      throw new PathSecurityError('Cannot move a folder inside itself', 400);
    }
  }

  if (destTargetResolved.exists) {
    throw new PathSecurityError(`"${itemName}" already exists in destination folder`, 409);
  }

  try {
    fs.renameSync(srcResolved.absPath, destTargetResolved.absPath);
  } catch (err) {
    if (err && err.code === 'EXDEV') {
      safeCrossDeviceMove(srcResolved.absPath, destTargetResolved.absPath);
    } else if (srcRoot !== destRoot) {
      safeCrossDeviceMove(srcResolved.absPath, destTargetResolved.absPath);
    } else {
      throw err;
    }
  }

  logger.audit('move', {
    fromRoot: srcRoot,
    from: srcResolved.relPath,
    toRoot: destRoot,
    to: destTargetResolved.relPath
  });

  return {
    fromRoot: srcRoot,
    fromRelPath: srcResolved.relPath,
    toRoot: destRoot,
    toRelPath: destTargetResolved.relPath
  };
}

function safeCrossDeviceMove(srcAbsPath, destAbsPath) {
  const srcStat = fs.statSync(srcAbsPath);
  if (srcStat.isDirectory()) {
    fs.cpSync(srcAbsPath, destAbsPath, {
      recursive: true,
      errorOnExist: true,
      force: false,
      dereference: false
    });
    if (!fs.existsSync(destAbsPath)) {
      throw new Error('Cross-drive folder copy verification failed');
    }
    fs.rmSync(srcAbsPath, { recursive: true, force: false });
  } else {
    fs.copyFileSync(srcAbsPath, destAbsPath, fs.constants.COPYFILE_EXCL);
    const destStat = fs.statSync(destAbsPath);
    if (destStat.size !== srcStat.size) {
      try {
        fs.unlinkSync(destAbsPath);
      } catch (_) {}
      throw new Error('Cross-drive file copy size mismatch');
    }
    fs.unlinkSync(srcAbsPath);
  }
}

function readTrashIndex(roots, rootName) {
  // Read-only: listing the Trash must never create .trash inside a shared folder.
  const indexResolved = resolveSafePath(roots, rootName, '.trash/index.json', {
    mustExist: false,
    allowTrashInternal: true
  });
  if (!indexResolved.exists) {
    return [];
  }
  try {
    const raw = fs.readFileSync(indexResolved.absPath, 'utf8');
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch (_) {
    return [];
  }
}

function writeTrashIndex(roots, rootName, items) {
  const trashDir = resolveSafePath(roots, rootName, '.trash', {
    mustExist: false,
    allowTrashInternal: true
  });
  if (!trashDir.exists) {
    fs.mkdirSync(trashDir.absPath, { recursive: true });
  }
  const indexResolved = resolveSafePath(roots, rootName, '.trash/index.json', {
    mustExist: false,
    allowTrashInternal: true
  });
  const tempResolved = resolveSafePath(
    roots,
    rootName,
    `.trash/index-${crypto.randomUUID()}.tmp`,
    { mustExist: false, allowTrashInternal: true }
  );
  fs.writeFileSync(tempResolved.absPath, JSON.stringify(items, null, 2), 'utf8');
  fs.renameSync(tempResolved.absPath, indexResolved.absPath);
}

function deleteToTrash(roots, rootName, relPath, logger) {
  if (!relPath) {
    throw new PathSecurityError('Cannot delete root folder', 400);
  }
  const srcResolved = resolveSafePath(roots, rootName, relPath, { mustExist: true });
  const stat = fs.statSync(srcResolved.absPath);
  const originalName = srcResolved.segments[srcResolved.segments.length - 1];
  const trashId = crypto.randomUUID();
  const storedFileName = `${trashId}_${originalName}`;

  const trashDir = resolveSafePath(roots, rootName, '.trash', {
    mustExist: false,
    allowTrashInternal: true
  });
  if (!trashDir.exists) {
    fs.mkdirSync(trashDir.absPath, { recursive: true });
  }

  const trashTarget = resolveSafePath(roots, rootName, `.trash/${storedFileName}`, {
    mustExist: false,
    allowTrashInternal: true
  });

  function stripReadOnlyRecursive(targetPath, visited = new Set()) {
    try {
      const real = fs.realpathSync.native ? fs.realpathSync.native(targetPath) : fs.realpathSync(targetPath);
      if (visited.has(real)) return;
      visited.add(real);
    } catch (_) {}
    try {
      if (process.platform === 'win32') {
        fs.chmodSync(targetPath, 0o777);
      }
    } catch (_) {}
    try {
      const s = fs.statSync(targetPath);
      if (s.isDirectory()) {
        const children = fs.readdirSync(targetPath, { withFileTypes: true });
        for (const child of children) {
          stripReadOnlyRecursive(path.join(targetPath, child.name), visited);
        }
      }
    } catch (_) {}
  }

  try {
    fs.renameSync(srcResolved.absPath, trashTarget.absPath);
  } catch (renameErr) {
    if (process.platform === 'win32' && (renameErr.code === 'EPERM' || renameErr.code === 'EACCES')) {
      stripReadOnlyRecursive(srcResolved.absPath);
      try {
        fs.renameSync(srcResolved.absPath, trashTarget.absPath);
      } catch (retryErr) {
        if (stat.isDirectory()) {
          try {
            fs.cpSync(srcResolved.absPath, trashTarget.absPath, { recursive: true });
            fs.rmSync(srcResolved.absPath, { recursive: true, force: true });
          } catch (cpRmErr) {
            try {
              if (fs.existsSync(trashTarget.absPath)) {
                fs.rmSync(trashTarget.absPath, { recursive: true, force: true });
              }
            } catch (_) {}
            const friendlyErr = new Error(
              `Permission denied by Windows on "${originalName}". Verify that files inside it are closed and not in use by other applications.`
            );
            friendlyErr.code = renameErr.code;
            throw friendlyErr;
          }
        } else {
          const friendlyErr = new Error(
            `File is locked or in use by another program: "${originalName}".`
          );
          friendlyErr.code = renameErr.code;
          throw friendlyErr;
        }
      }
    } else {
      throw renameErr;
    }
  }

  const index = readTrashIndex(roots, rootName);
  const record = {
    id: trashId,
    root: rootName,
    storedFileName,
    originalName,
    originalRelPath: srcResolved.relPath,
    isDirectory: stat.isDirectory(),
    size: stat.isDirectory() ? 0 : stat.size,
    deletedAt: new Date().toISOString()
  };
  index.unshift(record);
  writeTrashIndex(roots, rootName, index);

  logger.audit('delete_to_trash', {
    root: rootName,
    relPath: srcResolved.relPath,
    trashId
  });

  return record;
}

function listTrash(roots, filterRootName) {
  const result = [];
  const rootNames = filterRootName ? [filterRootName] : Array.from(roots.keys());

  for (const rName of rootNames) {
    if (!roots.has(rName)) continue;
    const index = readTrashIndex(roots, rName);
    for (const item of index) {
      result.push(item);
    }
  }
  result.sort((a, b) => String(b.deletedAt).localeCompare(String(a.deletedAt)));
  return result;
}

function restoreFromTrash(roots, rootName, trashId, logger) {
  if (!trashId || typeof trashId !== 'string' || !/^[a-zA-Z0-9-]+$/.test(trashId)) {
    throw new PathSecurityError('Invalid trash item ID', 400);
  }
  const index = readTrashIndex(roots, rootName);
  const idx = index.findIndex((item) => item.id === trashId);
  if (idx === -1) {
    throw new PathSecurityError('Trash item not found', 404);
  }

  const record = index[idx];
  const trashItemResolved = resolveSafePath(roots, rootName, `.trash/${record.storedFileName}`, {
    mustExist: true,
    allowTrashInternal: true
  });

  const origSegments = String(record.originalRelPath).split('/').filter(Boolean);
  const parentRel = origSegments.slice(0, -1).join('/');
  ensureDirectoryChain(roots, rootName, parentRel);

  const target = getAvailableTargetPath(roots, rootName, parentRel, record.originalName);
  fs.renameSync(trashItemResolved.absPath, target.absPath);

  index.splice(idx, 1);
  writeTrashIndex(roots, rootName, index);

  logger.audit('trash_restore', {
    root: rootName,
    trashId,
    restoredTo: target.relPath
  });

  return {
    root: rootName,
    id: trashId,
    restoredRelPath: target.relPath,
    restoredName: target.fileName
  };
}

function deleteFromTrashForever(roots, rootName, trashId, logger) {
  if (!trashId || typeof trashId !== 'string' || !/^[a-zA-Z0-9-]+$/.test(trashId)) {
    throw new PathSecurityError('Invalid trash item ID', 400);
  }
  const index = readTrashIndex(roots, rootName);
  const idx = index.findIndex((item) => item.id === trashId);
  if (idx === -1) {
    throw new PathSecurityError('Trash item not found', 404);
  }

  const record = index[idx];
  const trashItemResolved = resolveSafePath(roots, rootName, `.trash/${record.storedFileName}`, {
    mustExist: false,
    allowTrashInternal: true
  });

  if (trashItemResolved.exists) {
    fs.rmSync(trashItemResolved.absPath, { recursive: true, force: true });
  }

  index.splice(idx, 1);
  writeTrashIndex(roots, rootName, index);

  logger.audit('trash_delete_forever', {
    root: rootName,
    trashId,
    originalRelPath: record.originalRelPath
  });

  return { deleted: true, id: trashId };
}

function emptyTrash(roots, filterRootName, logger) {
  const rootNames = filterRootName ? [filterRootName] : Array.from(roots.keys());
  let removedCount = 0;

  for (const rName of rootNames) {
    if (!roots.has(rName)) continue;
    const trashDir = resolveSafePath(roots, rName, '.trash', {
      mustExist: false,
      allowTrashInternal: true
    });
    if (!trashDir.exists) continue;
    const index = readTrashIndex(roots, rName);
    for (const record of index) {
      try {
        const itemResolved = resolveSafePath(roots, rName, `.trash/${record.storedFileName}`, {
          mustExist: false,
          allowTrashInternal: true
        });
        if (itemResolved.exists) {
          fs.rmSync(itemResolved.absPath, { recursive: true, force: true });
          removedCount++;
        }
      } catch (_) {}
    }
    writeTrashIndex(roots, rName, []);
    logger.audit('trash_empty', { root: rName, count: index.length });
  }

  return { emptied: true, removedCount };
}

function readTextFile(roots, rootName, relPath) {
  const resolved = resolveSafePath(roots, rootName, relPath, { mustExist: true });
  const stat = fs.statSync(resolved.absPath);
  if (stat.isDirectory()) {
    throw new PathSecurityError('Cannot open a folder in text editor', 400);
  }
  if (stat.size > MAX_TEXT_EDIT_BYTES) {
    throw new PathSecurityError('File exceeds the 2 MB limit for the in-browser text editor', 413);
  }

  const fileName = resolved.segments[resolved.segments.length - 1];
  const classification = classifyFile(fileName);
  if (!classification.editableText) {
    throw new PathSecurityError('File type is not supported in the text editor', 415);
  }

  const content = fs.readFileSync(resolved.absPath, 'utf8');
  return {
    root: rootName,
    relPath: resolved.relPath,
    name: fileName,
    content,
    size: stat.size,
    mtimeMs: Math.floor(stat.mtimeMs)
  };
}

function saveTextFile(roots, rootName, relPath, content, expectedMtimeMs, logger) {
  if (typeof content !== 'string') {
    throw new PathSecurityError('Text content must be a string', 400);
  }
  const byteLength = Buffer.byteLength(content, 'utf8');
  if (byteLength > MAX_TEXT_EDIT_BYTES) {
    throw new PathSecurityError('Content exceeds the 2 MB editor limit', 413);
  }

  const resolved = resolveSafePath(roots, rootName, relPath, { mustExist: true });
  const stat = fs.statSync(resolved.absPath);
  if (stat.isDirectory()) {
    throw new PathSecurityError('Target is a directory', 400);
  }

  const fileName = resolved.segments[resolved.segments.length - 1];
  const classification = classifyFile(fileName);
  if (!classification.editableText) {
    throw new PathSecurityError('File type cannot be edited as text', 415);
  }

  const currentMtime = Math.floor(stat.mtimeMs);
  const clientMtime = Number(expectedMtimeMs);
  if (!Number.isFinite(clientMtime) || Math.abs(currentMtime - Math.floor(clientMtime)) > 2) {
    throw new PathSecurityError(
      'Conflict detected: the file was modified on disk since you opened it. Reload to view changes.',
      409
    );
  }

  // Atomic write via temporary file in the root's .trash staging area (same volume) + renameSync
  const trashDir = resolveSafePath(roots, rootName, '.trash', {
    mustExist: false,
    allowTrashInternal: true
  });
  if (!trashDir.exists) {
    fs.mkdirSync(trashDir.absPath, { recursive: true });
  }
  const tempRel = `.trash/edit-${crypto.randomUUID()}.tmp`;
  const tempResolved = resolveSafePath(roots, rootName, tempRel, {
    mustExist: false,
    allowTrashInternal: true
  });

  try {
    const fd = fs.openSync(tempResolved.absPath, 'w', 0o600);
    try {
      fs.writeFileSync(fd, content, 'utf8');
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    fs.renameSync(tempResolved.absPath, resolved.absPath);
  } catch (err) {
    try {
      if (fs.existsSync(tempResolved.absPath)) {
        fs.unlinkSync(tempResolved.absPath);
      }
    } catch (_) {}
    throw err;
  }

  const updatedStat = fs.statSync(resolved.absPath);
  logger.audit('text_edit', {
    root: rootName,
    relPath: resolved.relPath,
    bytes: updatedStat.size
  });

  return {
    root: rootName,
    relPath: resolved.relPath,
    size: updatedStat.size,
    mtimeMs: Math.floor(updatedStat.mtimeMs)
  };
}

module.exports = {
  MAX_TEXT_EDIT_BYTES,
  classifyFile,
  getDiskSpace,
  assertFreeDiskSpace,
  listDirectory,
  ensureDirectoryChain,
  createFolder,
  renameEntry,
  moveSingleEntry,
  deleteToTrash,
  listTrash,
  restoreFromTrash,
  deleteFromTrashForever,
  emptyTrash,
  readTextFile,
  saveTextFile
};
