'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const {
  PathSecurityError,
  resolveSafePath,
  sanitizeFileName,
  getAvailableTargetPath
} = require('./paths');
const {
  assertFreeDiskSpace,
  ensureDirectoryChain,
  classifyFile
} = require('./storage');

const DEFAULT_CHUNK_SIZE = 8 * 1024 * 1024;
const STALE_UPLOAD_MS = 24 * 60 * 60 * 1000;
const MAX_ACTIVE_UPLOAD_SESSIONS = 50;

function parseRelativeFolderStructure(rawRelativePath) {
  if (!rawRelativePath || typeof rawRelativePath !== 'string') {
    return [];
  }
  const parts = rawRelativePath.split(/[\\/]/).filter(Boolean);
  if (parts.length <= 1) {
    return [];
  }
  const folderParts = parts.slice(0, -1);
  return folderParts.map((seg) => sanitizeFileName(seg));
}

function createUploadManager(config, logger, onFileCreated) {
  const stagingDir = path.join(config.dataDir, 'upload-staging');
  fs.mkdirSync(stagingDir, { recursive: true });

  const sessions = new Map();

  function cleanupPartFile(partPath) {
    try {
      if (partPath && fs.existsSync(partPath)) {
        fs.unlinkSync(partPath);
      }
    } catch (_) {}
  }

  function sweepStaleUploads() {
    const now = Date.now();
    for (const [id, session] of sessions.entries()) {
      if (now - session.updatedAt > STALE_UPLOAD_MS) {
        cleanupPartFile(session.partPath);
        sessions.delete(id);
      }
    }
    try {
      const files = fs.readdirSync(stagingDir);
      for (const f of files) {
        if (!f.endsWith('.part')) continue;
        const full = path.join(stagingDir, f);
        const st = fs.statSync(full);
        if (now - st.mtimeMs > STALE_UPLOAD_MS) {
          cleanupPartFile(full);
        }
      }
    } catch (_) {}
  }

  sweepStaleUploads();
  const sweepTimer = setInterval(sweepStaleUploads, 30 * 60 * 1000);
  if (sweepTimer.unref) sweepTimer.unref();

  function initUpload({ root, targetFolderRelPath = '', relativePath = '', fileName, totalSize }) {
    sweepStaleUploads();
    if (sessions.size >= MAX_ACTIVE_UPLOAD_SESSIONS) {
      throw new PathSecurityError('Too many concurrent upload sessions', 429);
    }
    if (!root || !config.roots.has(root)) {
      throw new PathSecurityError('Unknown storage root', 400);
    }

    const sizeNum = Number(totalSize);
    if (!Number.isInteger(sizeNum) || sizeNum < 0) {
      throw new PathSecurityError('Invalid totalSize for upload', 400);
    }
    if (sizeNum > config.maxUploadBytes) {
      throw new PathSecurityError(
        `File exceeds maximum upload limit of ${Math.round(config.maxUploadBytes / (1024 * 1024))} MB`,
        413
      );
    }

    const baseFolderResolved = resolveSafePath(config.roots, root, targetFolderRelPath || '', {
      mustExist: true
    });
    if (!fs.statSync(baseFolderResolved.absPath).isDirectory()) {
      throw new PathSecurityError('Destination path is not a folder', 400);
    }

    const subFolders = parseRelativeFolderStructure(relativePath);
    const rawLeafName = fileName || (relativePath ? relativePath.split(/[\\/]/).pop() : '');
    const safeFileName = sanitizeFileName(rawLeafName);

    const combinedSegments = [
      ...baseFolderResolved.segments,
      ...subFolders
    ];
    const destFolderRel = combinedSegments.join('/');
    // Verify the full target path structure passes resolveSafePath before accepting any bytes
    resolveSafePath(
      config.roots,
      root,
      destFolderRel ? `${destFolderRel}/${safeFileName}` : safeFileName,
      { mustExist: false }
    );

    assertFreeDiskSpace(baseFolderResolved.rootRealPath, sizeNum, config.minFreeDiskBytes);

    const uploadId = crypto.randomUUID();
    const partPath = path.join(stagingDir, `${uploadId}.part`);
    fs.writeFileSync(partPath, Buffer.alloc(0), { mode: 0o600 });

    const session = {
      uploadId,
      root,
      rootRealPath: baseFolderResolved.rootRealPath,
      destFolderRel,
      fileName: safeFileName,
      totalSize: sizeNum,
      uploadedBytes: 0,
      partPath,
      createdAt: Date.now(),
      updatedAt: Date.now()
    };
    sessions.set(uploadId, session);

    return {
      uploadId,
      chunkSize: DEFAULT_CHUNK_SIZE,
      uploadedBytes: 0,
      totalSize: sizeNum
    };
  }

  function getStatus(uploadId) {
    const session = sessions.get(uploadId);
    if (!session) {
      throw new PathSecurityError('Upload session not found or expired', 404);
    }
    return {
      uploadId: session.uploadId,
      uploadedBytes: session.uploadedBytes,
      totalSize: session.totalSize,
      fileName: session.fileName
    };
  }

  function appendChunk(uploadId, offset, chunkBuffer) {
    const session = sessions.get(uploadId);
    if (!session) {
      throw new PathSecurityError('Upload session not found or expired', 404);
    }
    if (!Buffer.isBuffer(chunkBuffer)) {
      throw new PathSecurityError('Invalid chunk payload', 400);
    }

    const offsetNum = Number(offset);
    if (!Number.isInteger(offsetNum) || offsetNum < 0) {
      throw new PathSecurityError('Invalid chunk offset', 400);
    }

    if (offsetNum !== session.uploadedBytes) {
      const err = new PathSecurityError('Chunk offset mismatch', 409);
      err.uploadedBytes = session.uploadedBytes;
      throw err;
    }

    const newTotal = session.uploadedBytes + chunkBuffer.length;
    if (newTotal > session.totalSize || newTotal > config.maxUploadBytes) {
      cleanupPartFile(session.partPath);
      sessions.delete(uploadId);
      throw new PathSecurityError('Upload exceeded declared or maximum allowed size', 413);
    }

    try {
      assertFreeDiskSpace(session.rootRealPath, chunkBuffer.length, config.minFreeDiskBytes);
      const fd = fs.openSync(session.partPath, 'r+');
      try {
        fs.writeSync(fd, chunkBuffer, 0, chunkBuffer.length, offsetNum);
      } finally {
        fs.closeSync(fd);
      }
      session.uploadedBytes = newTotal;
      session.updatedAt = Date.now();
    } catch (err) {
      cleanupPartFile(session.partPath);
      sessions.delete(uploadId);
      throw err;
    }

    return {
      uploadId: session.uploadId,
      uploadedBytes: session.uploadedBytes,
      totalSize: session.totalSize
    };
  }

  function completeUpload(uploadId) {
    const session = sessions.get(uploadId);
    if (!session) {
      throw new PathSecurityError('Upload session not found or expired', 404);
    }

    try {
      if (!fs.existsSync(session.partPath)) {
        throw new PathSecurityError('Temporary upload data is missing', 400);
      }
      const stat = fs.statSync(session.partPath);
      if (session.uploadedBytes !== session.totalSize || stat.size !== session.totalSize) {
        throw new PathSecurityError(
          `Upload size verification failed (expected ${session.totalSize} bytes, received ${stat.size} bytes)`,
          400
        );
      }

      ensureDirectoryChain(config.roots, session.root, session.destFolderRel);
      const target = getAvailableTargetPath(
        config.roots,
        session.root,
        session.destFolderRel,
        session.fileName
      );

      try {
        fs.renameSync(session.partPath, target.absPath);
      } catch (moveErr) {
        if (moveErr && moveErr.code === 'EXDEV') {
          fs.copyFileSync(session.partPath, target.absPath, fs.constants.COPYFILE_EXCL);
          const verifyStat = fs.statSync(target.absPath);
          if (verifyStat.size !== session.totalSize) {
            try {
              fs.unlinkSync(target.absPath);
            } catch (_) {}
            throw new Error('Cross-drive upload finalization size mismatch');
          }
          cleanupPartFile(session.partPath);
        } else {
          throw moveErr;
        }
      }

      sessions.delete(uploadId);

      const finalStat = fs.statSync(target.absPath);
      const classification = classifyFile(target.fileName);

      logger.audit('upload_complete', {
        root: session.root,
        relPath: target.relPath,
        size: finalStat.size
      });

      if (typeof onFileCreated === 'function') {
        try {
          onFileCreated(session.root, target.relPath);
        } catch (_) {}
      }

      return {
        root: session.root,
        relPath: target.relPath,
        name: target.fileName,
        size: finalStat.size,
        mtimeMs: Math.floor(finalStat.mtimeMs),
        category: classification.category
      };
    } catch (err) {
      cleanupPartFile(session.partPath);
      sessions.delete(uploadId);
      throw err;
    }
  }

  function cancelUpload(uploadId) {
    const session = sessions.get(uploadId);
    if (!session) {
      return { cancelled: true };
    }
    cleanupPartFile(session.partPath);
    sessions.delete(uploadId);
    return { cancelled: true };
  }

  function shutdown() {
    clearInterval(sweepTimer);
    for (const session of sessions.values()) {
      cleanupPartFile(session.partPath);
    }
    sessions.clear();
  }

  return {
    initUpload,
    getStatus,
    appendChunk,
    completeUpload,
    cancelUpload,
    sweepStaleUploads,
    shutdown,
    stagingDir
  };
}

module.exports = {
  DEFAULT_CHUNK_SIZE,
  createUploadManager
};
