'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const express = require('express');
const helmet = require('helmet');
const archiver = require('archiver');
const busboy = require('busboy');

const { createLogger } = require('./logger');
const {
  verifyPasswordConstantTime,
  getPasswordFingerprint,
  createAuthMiddleware
} = require('./auth');
const { PathSecurityError, resolveSafePath, isHiddenEntry } = require('./paths');
const {
  classifyFile,
  getDiskSpace,
  listDirectory,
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
} = require('./storage');
const { createUploadManager } = require('./uploads');
const { createSearchIndex } = require('./search');
const { syncMountJunctions } = require('./mount-sync');
const { listPins, addPin, removePin } = require('./pins');

function formatContentDisposition(type, fileName) {
  const asciiFallback = String(fileName)
    .replace(/[^\x20-\x7e]/g, '_')
    .replace(/["\\]/g, '_');
  const encoded = encodeURIComponent(fileName);
  return `${type}; filename="${asciiFallback}"; filename*=UTF-8''${encoded}`;
}

function parseHttpRange(rangeHeader, totalSize) {
  if (!rangeHeader || typeof rangeHeader !== 'string' || !rangeHeader.startsWith('bytes=')) {
    return null;
  }
  const spec = rangeHeader.slice('bytes='.length).trim();
  if (spec.includes(',')) {
    return { unsatisfiable: true };
  }
  const [startStr, endStr] = spec.split('-');
  let start;
  let end;

  if (startStr === '') {
    const suffixLength = Number.parseInt(endStr, 10);
    if (!Number.isInteger(suffixLength) || suffixLength <= 0) {
      return { unsatisfiable: true };
    }
    if (totalSize === 0) {
      return { unsatisfiable: true };
    }
    start = Math.max(0, totalSize - suffixLength);
    end = totalSize - 1;
  } else {
    start = Number.parseInt(startStr, 10);
    end = endStr ? Number.parseInt(endStr, 10) : totalSize - 1;
    if (
      !Number.isInteger(start) ||
      !Number.isInteger(end) ||
      start < 0 ||
      start >= totalSize ||
      end < start
    ) {
      return { unsatisfiable: true };
    }
    end = Math.min(end, totalSize - 1);
  }

  return { start, end };
}

function appendDirectoryToArchive(archive, roots, rootName, dirRelPath, archivePrefix, visited = new Set()) {
  const dirResolved = resolveSafePath(roots, rootName, dirRelPath, { mustExist: true });
  const realDir = dirResolved.absPath.toLowerCase();
  if (visited.has(realDir)) {
    return;
  }
  visited.add(realDir);

  const dirents = fs.readdirSync(dirResolved.absPath, { withFileTypes: true });

  if (dirents.length === 0 && archivePrefix) {
    archive.append('', { name: `${archivePrefix}/` });
    return;
  }

  for (const dirent of dirents) {
    if (isHiddenEntry(dirent.name)) continue;
    const childRel = dirResolved.relPath
      ? `${dirResolved.relPath}/${dirent.name}`
      : dirent.name;
    let childResolved;
    try {
      childResolved = resolveSafePath(roots, rootName, childRel, { mustExist: true });
    } catch (_) {
      continue;
    }

    let stat;
    try {
      stat = fs.statSync(childResolved.absPath);
    } catch (_) {
      continue;
    }

    const entryArchiveName = archivePrefix ? `${archivePrefix}/${dirent.name}` : dirent.name;
    if (stat.isDirectory()) {
      appendDirectoryToArchive(archive, roots, rootName, childResolved.relPath, entryArchiveName, visited);
    } else if (stat.isFile()) {
      archive.file(childResolved.absPath, { name: entryArchiveName });
    }
  }
}

function createApp(config) {
  const logger = createLogger(config.dataDir);
  if (config.mountDir) {
    try {
      const mountSummary = syncMountJunctions(config.roots, config.mountDir, logger);
      logger.info('Synchronized HomeVaultMount junctions', {
        mountDir: config.mountDir,
        synced: mountSummary.synced.length,
        removed: mountSummary.removed.length
      });
    } catch (err) {
      logger.error('Failed to synchronize HomeVaultMount junctions on startup', err);
    }
  }
  const searchIndex = createSearchIndex(config, logger);
  const uploadManager = createUploadManager(config, logger, (rootName, relPath) => {
    searchIndex.refreshPathImmediate(rootName, relPath);
  });

  const auth = createAuthMiddleware(config, logger);

  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', 1);

  app.use(
    helmet({
      contentSecurityPolicy: {
        useDefaults: false,
        directives: {
          defaultSrc: ["'self'"],
          scriptSrc: ["'self'"],
          styleSrc: ["'self'"],
          imgSrc: ["'self'", 'blob:', 'data:'],
          mediaSrc: ["'self'", 'blob:'],
          frameSrc: ["'self'"],
          objectSrc: ["'none'"],
          frameAncestors: ["'self'"],
          connectSrc: ["'self'"],
          workerSrc: ["'self'"],
          manifestSrc: ["'self'"],
          baseUri: ["'self'"],
          formAction: ["'self'"]
        }
      },
      crossOriginEmbedderPolicy: false,
      frameguard: { action: 'sameorigin' }
    })
  );

  // Unauthenticated lightweight health endpoint
  app.get('/health', (_req, res) => {
    res.status(200).type('text/plain').send('ok');
  });

  // Security boundary: The main server (port 3000) has NO admin routes at all.
  // Admin management runs exclusively on a separate loopback-only listener (ADMIN_PORT).
  app.use(['/admin', '/admin-api', '/admin.html', '/admin.js'], (_req, res) => {
    res.status(404).json({ error: 'Not found' });
  });

  app.use(auth.ensureLoopbackSecureProto);
  app.use(auth.sessionMiddleware);

  // Serve static frontend shell
  const publicDir = path.join(__dirname, '..', 'public');
  app.use(
    express.static(publicDir, {
      index: 'index.html',
      dotfiles: 'ignore',
      etag: true,
      maxAge: 0
    })
  );

  // Block raw encoded traversal sequences in URL before routing
  app.use((req, res, next) => {
    const rawUrl = String(req.originalUrl || '');
    if (/%00/i.test(rawUrl) || /%252e/i.test(rawUrl)) {
      return res.status(400).json({ error: 'Invalid URL encoding' });
    }
    next();
  });

  // Validate that query parameters are simple strings (reject arrays, duplicate keys, or bracketed objects)
  app.use((req, res, next) => {
    if (req.query && typeof req.query === 'object') {
      for (const [key, val] of Object.entries(req.query)) {
        if (Array.isArray(val) || (typeof val === 'object' && val !== null)) {
          return res.status(400).json({ error: `Invalid query parameter: ${key}` });
        }
      }
    }
    next();
  });

  // Require custom CSRF header on every non-GET/HEAD/OPTIONS request
  app.use(auth.requireCsrf);

  // JSON parser for API/auth requests (except raw binary chunk route)
  const jsonParser = express.json({ limit: '4mb' });
  app.use((req, res, next) => {
    if (req.path.startsWith('/api/uploads/') && req.path.endsWith('/chunk')) {
      return next();
    }
    return jsonParser(req, res, (err) => {
      if (err) return next(err);
      if (req.method !== 'GET' && req.method !== 'HEAD' && req.method !== 'OPTIONS') {
        if (req.is('json')) {
          if (req.body === null || typeof req.body !== 'object' || Array.isArray(req.body)) {
            return res.status(400).json({ error: 'Request body must be a valid JSON object' });
          }
        }
      }
      next();
    });
  });

  // Authentication endpoints
  app.get('/auth/session', (req, res) => {
    res.json({ authenticated: auth.isSessionValid(req) });
  });

  app.post(
    '/auth/login',
    auth.globalLoginLimiter,
    auth.ipLoginLimiter,
    (req, res) => {
      const password = req.body && typeof req.body.password === 'string' ? req.body.password : '';
      const valid = verifyPasswordConstantTime(password, config.passwordHash);

      if (!valid) {
        auth.recordLoginFailure(req.ip);
        logger.audit('login_failure', { ip: req.ip });
        return res.status(401).json({ error: 'Incorrect password' });
      }

      auth.clearLoginFailure(req.ip);
      req.session = {
        authenticated: true,
        pwdFp: getPasswordFingerprint(config.passwordHash),
        iat: Date.now(),
        sid: crypto.randomUUID()
      };
      logger.audit('login_success', { ip: req.ip });
      return res.json({ authenticated: true });
    }
  );

  app.post('/auth/logout', (req, res) => {
    if (req.session && req.session.sid) {
      auth.revokeSession(req.session.sid, req.session.iat);
    }
    req.session = null;
    logger.audit('logout', { ip: req.ip });
    res.json({ authenticated: false });
  });

  // All /api routes require a valid session
  app.use('/api', auth.requireAuth);

  app.get('/api/roots', (_req, res) => {
    const rootsList = [];
    for (const [name, info] of config.roots.entries()) {
      const space = getDiskSpace(info.realPath);
      rootsList.push({
        name,
        freeBytes: space.freeBytes,
        totalBytes: space.totalBytes
      });
    }
    res.json({
      roots: rootsList,
      maxUploadBytes: config.maxUploadBytes,
      adminPort: config.adminEnabled !== false ? (config.adminPort || 3001) : null
    });
  });

  // Shared folders must only be managed locally on the server host via manage-shares.ps1
  app.all(['/api/roots/*', '/api/system/folders'], (_req, res) => {
    res.status(404).json({ error: 'Shared folders can only be managed locally on the server via manage-shares.ps1' });
  });
  app.post('/api/roots', (_req, res) => {
    res.status(404).json({ error: 'Shared folders can only be managed locally on the server via manage-shares.ps1' });
  });
  app.delete('/api/roots', (_req, res) => {
    res.status(404).json({ error: 'Shared folders can only be managed locally on the server via manage-shares.ps1' });
  });

  app.get('/api/files/list', (req, res, next) => {
    try {
      const rootName = String(req.query.root || '');
      const relPath = String(req.query.path || '');
      const sortBy = String(req.query.sort || 'name');
      const sortDir = String(req.query.dir || 'asc');
      const data = listDirectory(config.roots, rootName, relPath, sortBy, sortDir);
      res.json(data);
    } catch (err) {
      next(err);
    }
  });

  app.post('/api/files/mkdir', (req, res, next) => {
    try {
      const { root, parentPath = '', name } = req.body || {};
      const created = createFolder(config.roots, String(root || ''), String(parentPath || ''), String(name || ''), logger);
      searchIndex.refreshPathImmediate(created.root, created.relPath);
      res.status(201).json(created);
    } catch (err) {
      next(err);
    }
  });

  app.post('/api/files/rename', (req, res, next) => {
    try {
      const { root, path: relPath, newName } = req.body || {};
      const renamed = renameEntry(
        config.roots,
        String(root || ''),
        String(relPath || ''),
        String(newName || ''),
        logger
      );
      searchIndex.refreshPathImmediate(renamed.root, renamed.oldRelPath);
      searchIndex.refreshPathImmediate(renamed.root, renamed.newRelPath);
      res.json(renamed);
    } catch (err) {
      next(err);
    }
  });

  app.post('/api/files/move', (req, res, next) => {
    try {
      const { items, srcRoot, srcPath, destRoot, destFolderPath = '' } = req.body || {};
      let list;
      if (items !== undefined) {
        if (!Array.isArray(items) || items.length === 0) {
          return res.status(400).json({ error: 'items must be a non-empty array' });
        }
        for (const item of items) {
          if (!item || typeof item !== 'object' || Array.isArray(item)) {
            return res.status(400).json({ error: 'Each item in items must be an object' });
          }
          if (typeof item.root !== 'string' || typeof item.path !== 'string') {
            return res.status(400).json({ error: 'Each item must have string root and path properties' });
          }
        }
        list = items;
      } else {
        if (typeof srcRoot !== 'string' || typeof srcPath !== 'string') {
          return res.status(400).json({ error: 'srcRoot and srcPath must be strings' });
        }
        list = [{ root: srcRoot, path: srcPath }];
      }

      const moved = [];
      for (const item of list) {
        const resMove = moveSingleEntry(
          config.roots,
          String(item.root || ''),
          String(item.path || ''),
          String(destRoot || ''),
          String(destFolderPath || ''),
          logger
        );
        searchIndex.refreshPathImmediate(resMove.fromRoot, resMove.fromRelPath);
        searchIndex.refreshPathImmediate(resMove.toRoot, resMove.toRelPath);
        moved.push(resMove);
      }
      res.json({ moved });
    } catch (err) {
      next(err);
    }
  });

  app.post('/api/files/delete', (req, res, next) => {
    try {
      const { items, root, path: singlePath } = req.body || {};
      let list;
      if (items !== undefined) {
        if (!Array.isArray(items) || items.length === 0) {
          return res.status(400).json({ error: 'items must be a non-empty array' });
        }
        for (const item of items) {
          if (!item || typeof item !== 'object' || Array.isArray(item)) {
            return res.status(400).json({ error: 'Each item in items must be an object' });
          }
          if (typeof item.root !== 'string' || typeof item.path !== 'string') {
            return res.status(400).json({ error: 'Each item must have string root and path properties' });
          }
        }
        list = items;
      } else {
        if (typeof root !== 'string' || typeof singlePath !== 'string') {
          return res.status(400).json({ error: 'root and path must be strings' });
        }
        list = [{ root, path: singlePath }];
      }

      const deleted = [];
      const errors = [];

      for (const item of list) {
        try {
          const record = deleteToTrash(
            config.roots,
            String(item.root || ''),
            String(item.path || ''),
            logger
          );
          searchIndex.refreshPathImmediate(record.root, record.originalRelPath);
          deleted.push(record);
        } catch (itemErr) {
          errors.push({
            root: String(item.root || ''),
            path: String(item.path || ''),
            error: itemErr.message
          });
        }
      }

      if (deleted.length === 0 && errors.length > 0) {
        return res.status(400).json({
          error: errors.length === 1
            ? errors[0].error
            : `Could not move items to trash: ${errors.map((e) => e.error).join('; ')}`,
          errors
        });
      }

      res.json({
        deleted,
        errors: errors.length > 0 ? errors : undefined
      });
    } catch (err) {
      next(err);
    }
  });

  // Download file (with HTTP Range support) or stream folder as a zip archive
  app.get('/api/files/download', (req, res, next) => {
    try {
      const rootName = String(req.query.root || '');
      const relPath = String(req.query.path || '');
      const wantInline = req.query.inline === '1';

      const resolved = resolveSafePath(config.roots, rootName, relPath, { mustExist: true });
      const stat = fs.statSync(resolved.absPath);
      const itemName = resolved.segments.length > 0
        ? resolved.segments[resolved.segments.length - 1]
        : rootName;

      if (stat.isDirectory()) {
        const zipFileName = `${itemName}.zip`;
        res.setHeader('Content-Type', 'application/zip');
        res.setHeader('Content-Disposition', formatContentDisposition('attachment', zipFileName));

        const archive = archiver('zip', { zlib: { level: 5 } });
        archive.on('error', () => {
          if (!res.headersSent) {
            res.status(500).end();
          } else {
            res.destroy();
          }
        });
        archive.pipe(res);
        const prefix = resolved.segments.length > 0 ? itemName : '';
        appendDirectoryToArchive(archive, config.roots, rootName, resolved.relPath, prefix);
        archive.finalize();
        return;
      }

      const classification = classifyFile(itemName);
      const serveInline = wantInline && classification.inlineAllowed;

      if (serveInline) {
        res.setHeader('Content-Type', classification.inlineMime);
        res.setHeader('Content-Disposition', formatContentDisposition('inline', itemName));
      } else {
        res.setHeader('Content-Type', 'application/octet-stream');
        res.setHeader('Content-Disposition', formatContentDisposition('attachment', itemName));
      }

      res.setHeader('Accept-Ranges', 'bytes');
      const totalSize = stat.size;
      const rangeHeader = req.headers.range;

      if (rangeHeader) {
        const parsedRange = parseHttpRange(rangeHeader, totalSize);
        if (!parsedRange || parsedRange.unsatisfiable) {
          res.setHeader('Content-Range', `bytes */${totalSize}`);
          return res.status(416).end();
        }
        const { start, end } = parsedRange;
        const chunkLength = end - start + 1;
        res.status(206);
        res.setHeader('Content-Range', `bytes ${start}-${end}/${totalSize}`);
        res.setHeader('Content-Length', String(chunkLength));
        const stream = fs.createReadStream(resolved.absPath, { start, end });
        stream.on('error', () => res.destroy());
        stream.pipe(res);
        return;
      }

      res.status(200);
      res.setHeader('Content-Length', String(totalSize));
      const stream = fs.createReadStream(resolved.absPath);
      stream.on('error', () => res.destroy());
      stream.pipe(res);
    } catch (err) {
      next(err);
    }
  });

  // Stream multiple selected files/folders as a single zip archive
  app.get('/api/files/zip', (req, res, next) => {
    try {
      const rootName = String(req.query.root || '');
      let pathsList = [];
      if (typeof req.query.paths === 'string') {
        try {
          pathsList = JSON.parse(req.query.paths);
        } catch (_) {
          pathsList = req.query.paths.split(',').filter(Boolean);
        }
      }
      if (!Array.isArray(pathsList) || pathsList.length === 0) {
        throw new PathSecurityError('No paths provided for zip download', 400);
      }
      pathsList = Array.from(new Set(pathsList.map((p) => String(p || ''))));

      const resolvedItems = pathsList.map((rel) => {
        const resolved = resolveSafePath(config.roots, rootName, String(rel), { mustExist: true });
        const stat = fs.statSync(resolved.absPath);
        const name = resolved.segments[resolved.segments.length - 1] || rootName;
        return { resolved, stat, name };
      });

      const archiveName = resolvedItems.length === 1
        ? `${resolvedItems[0].name}.zip`
        : `${rootName}-selection.zip`;

      res.setHeader('Content-Type', 'application/zip');
      res.setHeader('Content-Disposition', formatContentDisposition('attachment', archiveName));

      const archive = archiver('zip', { zlib: { level: 5 } });
      archive.on('error', () => {
        if (!res.headersSent) res.status(500).end();
        else res.destroy();
      });
      archive.pipe(res);

      for (const item of resolvedItems) {
        if (item.stat.isDirectory()) {
          appendDirectoryToArchive(archive, config.roots, rootName, item.resolved.relPath, item.name);
        } else if (item.stat.isFile()) {
          archive.file(item.resolved.absPath, { name: item.name });
        }
      }
      archive.finalize();
    } catch (err) {
      next(err);
    }
  });

  // Text editor endpoints
  app.get('/api/files/text', (req, res, next) => {
    try {
      const rootName = String(req.query.root || '');
      const relPath = String(req.query.path || '');
      const data = readTextFile(config.roots, rootName, relPath);
      res.json(data);
    } catch (err) {
      next(err);
    }
  });

  app.put('/api/files/text', (req, res, next) => {
    try {
      const { root, path: relPath, content, expectedMtimeMs } = req.body || {};
      const saved = saveTextFile(
        config.roots,
        String(root || ''),
        String(relPath || ''),
        content,
        expectedMtimeMs,
        logger
      );
      searchIndex.refreshPathImmediate(saved.root, saved.relPath);
      res.json(saved);
    } catch (err) {
      next(err);
    }
  });

  // Resumable chunked upload endpoints
  app.post('/api/uploads/init', (req, res, next) => {
    try {
      const { root, targetFolder = '', relativePath = '', fileName, totalSize } = req.body || {};
      const session = uploadManager.initUpload({
        root: String(root || ''),
        targetFolderRelPath: String(targetFolder || ''),
        relativePath: String(relativePath || ''),
        fileName: String(fileName || ''),
        totalSize
      });
      res.status(201).json(session);
    } catch (err) {
      next(err);
    }
  });

  app.get('/api/uploads/:uploadId/status', (req, res, next) => {
    try {
      const status = uploadManager.getStatus(String(req.params.uploadId || ''));
      res.json(status);
    } catch (err) {
      next(err);
    }
  });

  const rawChunkParser = express.raw({
    type: () => true,
    limit: '16mb'
  });

  app.patch('/api/uploads/:uploadId/chunk', (req, res, next) => {
    const uploadId = String(req.params.uploadId || '');
    const offset = req.headers['x-chunk-offset'] !== undefined
      ? req.headers['x-chunk-offset']
      : req.query.offset;

    const contentType = String(req.headers['content-type'] || '');
    if (contentType.startsWith('multipart/form-data')) {
      try {
        const bb = busboy({ headers: req.headers, limits: { files: 1, fileSize: 16 * 1024 * 1024 } });
        const buffers = [];
        let limitHit = false;
        bb.on('file', (_name, file) => {
          file.on('limit', () => {
            limitHit = true;
          });
          file.on('data', (d) => buffers.push(d));
        });
        bb.on('finish', () => {
          if (limitHit) {
            return res.status(413).json({ error: 'Chunk exceeds maximum allowed size of 16 MB' });
          }
          try {
            const updated = uploadManager.appendChunk(uploadId, offset, Buffer.concat(buffers));
            res.json(updated);
          } catch (err) {
            next(err);
          }
        });
        bb.on('error', (err) => next(err));
        req.pipe(bb);
      } catch (err) {
        next(err);
      }
      return;
    }

    rawChunkParser(req, res, (parseErr) => {
      if (parseErr) return next(parseErr);
      try {
        const bodyBuf = Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0);
        const updated = uploadManager.appendChunk(uploadId, offset, bodyBuf);
        res.json(updated);
      } catch (err) {
        next(err);
      }
    });
  });

  app.post('/api/uploads/:uploadId/complete', (req, res, next) => {
    try {
      const finalized = uploadManager.completeUpload(String(req.params.uploadId || ''));
      res.json(finalized);
    } catch (err) {
      next(err);
    }
  });

  app.delete('/api/uploads/:uploadId', (req, res, next) => {
    try {
      const cancelled = uploadManager.cancelUpload(String(req.params.uploadId || ''));
      res.json(cancelled);
    } catch (err) {
      next(err);
    }
  });

  // Trash endpoints
  app.get('/api/trash', (req, res, next) => {
    try {
      const rootFilter = req.query.root ? String(req.query.root) : undefined;
      const items = listTrash(config.roots, rootFilter);
      res.json({ items });
    } catch (err) {
      next(err);
    }
  });

  app.post('/api/trash/restore', (req, res, next) => {
    try {
      const { root, id } = req.body || {};
      const restored = restoreFromTrash(
        config.roots,
        String(root || ''),
        String(id || ''),
        logger
      );
      searchIndex.refreshPathImmediate(restored.root, restored.restoredRelPath);
      res.json(restored);
    } catch (err) {
      next(err);
    }
  });

  app.delete('/api/trash/item', (req, res, next) => {
    try {
      const { root, id } = req.body || {};
      const result = deleteFromTrashForever(
        config.roots,
        String(root || ''),
        String(id || ''),
        logger
      );
      res.json(result);
    } catch (err) {
      next(err);
    }
  });

  app.delete('/api/trash/empty', (req, res, next) => {
    try {
      const rootFilter = req.body && req.body.root ? String(req.body.root) : undefined;
      const result = emptyTrash(config.roots, rootFilter, logger);
      res.json(result);
    } catch (err) {
      next(err);
    }
  });

  // Search endpoint
  app.get('/api/search', (req, res, next) => {
    try {
      const q = String(req.query.q || '');
      if (q.length > 256) {
        return res.status(400).json({ error: 'Search query exceeds maximum length of 256 characters' });
      }
      const limit = Number(req.query.limit || 100);
      const results = searchIndex.search(q, limit);
      res.json(results);
    } catch (err) {
      next(err);
    }
  });

  // Download Windows File Explorer Sidebar Connector bundle (.zip)
  app.get('/api/explorer-connector/download', (req, res, next) => {
    try {
      const connectorDir = path.resolve(__dirname, '..', 'explorer-connector');
      const allowedFiles = [
        'install-homevault-explorer.ps1',
        'uninstall-homevault-explorer.ps1',
        'Install-HomeVault-Explorer.bat',
        'Uninstall-HomeVault-Explorer.bat',
        'homevault.ico',
        'README.txt'
      ];

      const resolvedFiles = [];
      for (const name of allowedFiles) {
        const fullPath = path.join(connectorDir, name);
        if (!fs.existsSync(fullPath) || !fs.statSync(fullPath).isFile()) {
          return res.status(404).json({ error: 'Explorer connector package is incomplete on server' });
        }
        resolvedFiles.push({ name, fullPath });
      }

      logger.audit('explorer_connector_download', { ip: req.ip });
      res.setHeader('Content-Type', 'application/zip');
      res.setHeader('Cache-Control', 'no-store');
      res.setHeader('Content-Disposition', formatContentDisposition('attachment', 'HomeVault-Explorer-Connector.zip'));

      const archive = archiver('zip', { zlib: { level: 6 } });
      archive.on('error', () => {
        if (!res.headersSent) res.status(500).end();
        else res.destroy();
      });
      archive.pipe(res);

      for (const file of resolvedFiles) {
        archive.file(file.fullPath, { name: file.name });
      }
      archive.finalize();
    } catch (err) {
      next(err);
    }
  });

  // Pinned folders (synced in DATA_DIR/pinned-folders.json)
  app.get('/api/pins', (_req, res, next) => {
    try {
      const pins = listPins(config.dataDir, config.roots);
      res.json({ pins });
    } catch (err) {
      next(err);
    }
  });

  app.post('/api/pins', (req, res, next) => {
    try {
      if (!req.body || typeof req.body !== 'object' || Array.isArray(req.body)) {
        return res.status(400).json({ error: 'Invalid request body' });
      }
      const { root, path: relPath } = req.body;
      if (typeof root !== 'string' || (relPath !== undefined && typeof relPath !== 'string')) {
        return res.status(400).json({ error: 'Invalid pin target' });
      }
      const pins = addPin(config.dataDir, config.roots, root, relPath || '');
      logger.audit('folder_pinned', {
        ip: req.ip,
        root: root.trim(),
        path: relPath || ''
      });
      res.json({ pins });
    } catch (err) {
      next(err);
    }
  });

  app.delete('/api/pins', (req, res, next) => {
    try {
      if (!req.body || typeof req.body !== 'object' || Array.isArray(req.body)) {
        return res.status(400).json({ error: 'Invalid request body' });
      }
      const { root, path: relPath } = req.body;
      if (typeof root !== 'string' || (relPath !== undefined && typeof relPath !== 'string')) {
        return res.status(400).json({ error: 'Invalid pin target' });
      }
      const pins = removePin(config.dataDir, config.roots, root, relPath || '');
      logger.audit('folder_unpinned', {
        ip: req.ip,
        root: root.trim(),
        path: relPath || ''
      });
      res.json({ pins });
    } catch (err) {
      next(err);
    }
  });

  // Unknown API route handler
  app.use('/api', (_req, res) => {
    res.status(404).json({ error: 'API endpoint not found' });
  });

  // Global error handler: never leaks filesystem paths or stack traces
  app.use((err, req, res, _next) => {
    if (err instanceof PathSecurityError) {
      logger.audit('path_traversal_blocked', {
        ip: req.ip,
        method: req.method,
        path: req.originalUrl || req.path,
        error: err.message
      });
      const payload = { error: err.message };
      if (err.uploadedBytes !== undefined) {
        payload.uploadedBytes = err.uploadedBytes;
      }
      return res.status(err.statusCode || 400).json(payload);
    }

    if (err && err.type === 'entity.too.large') {
      return res.status(413).json({ error: 'Request payload exceeds size limit' });
    }

    logger.error('Unhandled request error', err);
    return res.status(500).json({ error: 'An unexpected error occurred while processing the request' });
  });

  function closeResources() {
    searchIndex.stop();
    uploadManager.shutdown();
  }

  return {
    app,
    logger,
    searchIndex,
    uploadManager,
    closeResources
  };
}

module.exports = {
  createApp
};
