'use strict';

const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');
const crypto = require('node:crypto');
const express = require('express');
const helmet = require('helmet');
const cookieSession = require('cookie-session');
const rateLimit = require('express-rate-limit');

const { verifyPasswordConstantTime, getPasswordFingerprint } = require('./auth');
const { getDiskSpace } = require('./storage');
const {
  validateCandidateShare,
  listSafeSubfolders,
  withEnvLock,
  writeStorageRootsToEnvSync
} = require('./share-validation');
const { syncMountJunctions } = require('./mount-sync');

const ADMIN_SESSION_MAX_AGE_MS = 15 * 60 * 1000; // 15 minutes

function deriveAdminSessionKey(sessionSecret) {
  return crypto
    .createHmac('sha256', String(sessionSecret))
    .update('hv-admin-session-key-v1')
    .digest('hex');
}

function createAdminServer(config, { logger, searchIndex } = {}) {
  const app = express();
  app.disable('x-powered-by');
  // Never trust proxy headers on the loopback-only admin server
  app.set('trust proxy', false);

  const server = http.createServer(app);
  server.headersTimeout = 15000;
  server.requestTimeout = 60000;
  server.keepAliveTimeout = 5000;

  const adminKey = deriveAdminSessionKey(config.sessionSecret);
  const revokedAdminSids = new Map(); // sid -> expiresAt

  function getActualAdminPort() {
    const addr = server.address();
    if (addr && typeof addr === 'object' && addr.port) {
      return addr.port;
    }
    return config.adminPort || 3001;
  }

  // Set Cache-Control: no-store on every admin response
  app.use((_req, res, next) => {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Pragma', 'no-cache');
    next();
  });

  // Strict CSP: no inline scripts, frame-ancestors 'none'
  app.use(
    helmet({
      contentSecurityPolicy: {
        useDefaults: false,
        directives: {
          defaultSrc: ["'self'"],
          scriptSrc: ["'self'"],
          styleSrc: ["'self'"],
          imgSrc: ["'self'", 'data:'],
          objectSrc: ["'none'"],
          frameAncestors: ["'none'"],
          connectSrc: ["'self'"],
          baseUri: ["'self'"],
          formAction: ["'self'"]
        }
      },
      crossOriginEmbedderPolicy: false,
      frameguard: { action: 'deny' }
    })
  );

  // Defense in depth 1: Reject any request carrying Forwarded / X-Forwarded-* / Tailscale-* headers
  app.use((req, res, next) => {
    const hdrKeys = Object.keys(req.headers);
    const hasProxyHeader = hdrKeys.some((k) => {
      const lower = k.toLowerCase();
      return (
        lower === 'forwarded' ||
        lower === 'x-forwarded-for' ||
        lower === 'x-forwarded-host' ||
        lower === 'x-forwarded-proto' ||
        lower.startsWith('tailscale-')
      );
    });

    if (hasProxyHeader) {
      if (logger) {
        logger.audit('admin_request_blocked', {
          ip: req.socket.remoteAddress || '127.0.0.1',
          method: req.method,
          path: req.path,
          reason: 'forwarded_header'
        });
      }
      return res.status(403).json({
        error: 'Admin listener rejects proxied or forwarded requests. Access directly on 127.0.0.1.'
      });
    }
    next();
  });

  // Defense in depth 2: Strict Host header validation (DNS rebinding protection)
  app.use((req, res, next) => {
    const actualPort = getActualAdminPort();
    const rawHost = String(req.headers.host || '').trim().toLowerCase();
    const allowedHost1 = `127.0.0.1:${actualPort}`;
    const allowedHost2 = `localhost:${actualPort}`;

    if (rawHost !== allowedHost1 && rawHost !== allowedHost2) {
      if (logger) {
        logger.audit('admin_request_blocked', {
          ip: req.socket.remoteAddress || '127.0.0.1',
          method: req.method,
          path: req.path,
          reason: 'bad_host',
          host: rawHost.slice(0, 128)
        });
      }
      return res.status(403).json({
        error: 'Forbidden Host header on admin listener.'
      });
    }
    next();
  });

  // Defense in depth 3: Strict Origin validation
  app.use((req, res, next) => {
    const rawOrigin = req.headers.origin;
    if (rawOrigin !== undefined) {
      const actualPort = getActualAdminPort();
      const normOrigin = String(rawOrigin).trim().toLowerCase();
      const allowedOrigin1 = `http://127.0.0.1:${actualPort}`;
      const allowedOrigin2 = `http://localhost:${actualPort}`;

      if (normOrigin !== allowedOrigin1 && normOrigin !== allowedOrigin2) {
        if (logger) {
          logger.audit('admin_request_blocked', {
            ip: req.socket.remoteAddress || '127.0.0.1',
            method: req.method,
            path: req.path,
            reason: 'bad_origin',
            origin: normOrigin.slice(0, 128)
          });
        }
        return res.status(403).json({
          error: 'Forbidden Origin header on admin listener.'
        });
      }
    }
    next();
  });

  // Separate cookie session for admin listener
  const adminSessionMiddleware = cookieSession({
    name: 'hv_admin_session',
    keys: [adminKey],
    maxAge: ADMIN_SESSION_MAX_AGE_MS,
    httpOnly: true,
    secure: false, // Loopback HTTP listener on 127.0.0.1
    sameSite: 'strict',
    path: '/'
  });

  app.use(adminSessionMiddleware);

  // Serve shared static assets needed for styling/icons
  const publicDir = path.join(__dirname, '..', 'public');
  app.get('/styles.css', (_req, res) => {
    res.sendFile(path.join(publicDir, 'styles.css'));
  });
  app.get('/icon-192.png', (_req, res) => {
    res.sendFile(path.join(publicDir, 'icon-192.png'));
  });
  app.get('/favicon.png', (_req, res) => {
    res.sendFile(path.join(publicDir, 'favicon.png'));
  });

  // Serve dedicated admin static frontend
  const adminPublicDir = path.join(__dirname, '..', 'admin-public');
  app.use(
    express.static(adminPublicDir, {
      index: 'index.html',
      dotfiles: 'ignore',
      etag: false,
      maxAge: 0
    })
  );

  // Defense in depth 4: Require custom CSRF header on every non-GET/HEAD/OPTIONS request
  app.use((req, res, next) => {
    if (req.method === 'GET' || req.method === 'HEAD' || req.method === 'OPTIONS') {
      return next();
    }
    const csrfHeader = req.headers['x-vault-csrf'];
    const requestedWith = req.headers['x-requested-with'];
    if (csrfHeader !== '1' && requestedWith !== 'HomeVault') {
      if (logger) {
        logger.audit('admin_request_blocked', {
          ip: req.socket.remoteAddress || '127.0.0.1',
          method: req.method,
          path: req.path,
          reason: 'missing_csrf'
        });
      }
      return res.status(403).json({
        error: 'Missing required CSRF protection header.'
      });
    }
    next();
  });

  const jsonParser = express.json({ limit: '256kb' });
  app.use((req, res, next) => {
    jsonParser(req, res, (err) => {
      if (err) {
        return res.status(400).json({ error: 'Invalid JSON request body.' });
      }
      if (req.method !== 'GET' && req.method !== 'HEAD' && req.method !== 'OPTIONS') {
        if (req.is('json')) {
          if (req.body === null || typeof req.body !== 'object' || Array.isArray(req.body)) {
            return res.status(400).json({ error: 'Request body must be a JSON object.' });
          }
        }
      }
      next();
    });
  });

  function isAdminSessionValid(req) {
    if (!req.session || req.session.authenticated !== true) {
      return false;
    }
    if (!req.session.sid || typeof req.session.sid !== 'string') {
      return false;
    }
    if (revokedAdminSids.has(req.session.sid)) {
      return false;
    }
    const now = Date.now();
    const lastActive = typeof req.session.lastActive === 'number' ? req.session.lastActive : req.session.iat;
    if (typeof lastActive !== 'number' || Number.isNaN(lastActive)) {
      return false;
    }
    if (lastActive > now + 60 * 1000 || now - lastActive > ADMIN_SESSION_MAX_AGE_MS) {
      return false;
    }
    const expectedFp = getPasswordFingerprint(config.passwordHash);
    if (req.session.pwdFp !== expectedFp) {
      return false;
    }
    // Sliding 15-minute expiration on activity
    req.session.lastActive = now;
    return true;
  }

  function requireAdminAuth(req, res, next) {
    if (!isAdminSessionValid(req)) {
      req.session = null;
      if (logger) {
        logger.audit('admin_request_blocked', {
          ip: req.socket.remoteAddress || '127.0.0.1',
          method: req.method,
          path: req.path,
          reason: 'unauth'
        });
      }
      return res.status(401).json({
        error: 'Admin session expired or not signed in.'
      });
    }
    next();
  }

  // Admin login rate limiting and progressive slowdown
  const failureHistory = new Map();
  function adminLoginSlowDown(req, _res, next) {
    const ip = req.socket.remoteAddress || '127.0.0.1';
    const now = Date.now();
    const entry = failureHistory.get(ip);
    if (!entry || entry.resetAt <= now) return next();
    if (entry.count >= 2) {
      const delayMs = Math.min((entry.count - 1) * 200, 1000);
      return setTimeout(next, delayMs);
    }
    next();
  }

  function recordAdminFailure(ip) {
    const now = Date.now();
    const entry = failureHistory.get(ip);
    if (!entry || entry.resetAt <= now) {
      failureHistory.set(ip, { count: 1, resetAt: now + 15 * 60 * 1000 });
    } else {
      entry.count += 1;
      entry.resetAt = now + 15 * 60 * 1000;
    }
  }

  const adminLoginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 5,
    skipSuccessfulRequests: true,
    standardHeaders: true,
    legacyHeaders: false,
    validate: false,
    keyGenerator: (req) => req.socket.remoteAddress || '127.0.0.1',
    handler: (req, res) => {
      if (logger) {
        logger.audit('admin_login_failure', {
          ip: req.socket.remoteAddress || '127.0.0.1',
          rateLimited: true
        });
      }
      res.status(429).json({
        error: 'Too many failed admin sign-in attempts. Wait 15 minutes before trying again.'
      });
    }
  });

  app.get('/admin-api/session', (req, res) => {
    res.json({
      authenticated: isAdminSessionValid(req),
      mainPort: config.port || 3000
    });
  });

  app.post('/admin-api/login', adminLoginSlowDown, adminLoginLimiter, (req, res) => {
    const ip = req.socket.remoteAddress || '127.0.0.1';
    const password = req.body && typeof req.body.password === 'string' ? req.body.password : '';
    const valid = verifyPasswordConstantTime(password, config.passwordHash);

    if (!valid) {
      recordAdminFailure(ip);
      if (logger) {
        logger.audit('admin_login_failure', { ip });
      }
      return res.status(401).json({ error: 'Incorrect vault password.' });
    }

    failureHistory.delete(ip);
    const now = Date.now();
    req.session = {
      authenticated: true,
      pwdFp: getPasswordFingerprint(config.passwordHash),
      iat: now,
      lastActive: now,
      sid: crypto.randomUUID()
    };

    if (logger) {
      logger.audit('admin_login_success', { ip });
    }
    return res.json({ authenticated: true });
  });

  app.post('/admin-api/logout', (req, res) => {
    if (req.session && req.session.sid) {
      revokedAdminSids.set(req.session.sid, Date.now() + ADMIN_SESSION_MAX_AGE_MS);
    }
    req.session = null;
    res.json({ authenticated: false });
  });

  // All remaining /admin-api routes require an active admin session
  app.use('/admin-api', requireAdminAuth);

  function formatSharesList() {
    const list = [];
    for (const [name, info] of config.roots.entries()) {
      const space = getDiskSpace(info.realPath);
      list.push({
        name,
        path: info.realPath,
        configuredPath: info.configuredPath,
        freeBytes: space.freeBytes,
        totalBytes: space.totalBytes
      });
    }
    return list;
  }

  app.get('/admin-api/shares', (_req, res) => {
    res.json({
      shares: formatSharesList(),
      mainPort: config.port || 3000
    });
  });

  app.get('/admin-api/browse', (req, res) => {
    try {
      const targetPath = typeof req.query.path === 'string' ? req.query.path : '';
      const result = listSafeSubfolders(targetPath, {
        dataDir: config.dataDir
      });
      res.json(result);
    } catch (err) {
      res.status(err.statusCode || 400).json({ error: err.message });
    }
  });

  app.post('/admin-api/shares/add', async (req, res) => {
    const ip = req.socket.remoteAddress || '127.0.0.1';
    const { name, path: rawPath, password } = req.body || {};

    // Step-up password verification required on every add
    const stepUpPassword = typeof password === 'string' ? password : '';
    if (!verifyPasswordConstantTime(stepUpPassword, config.passwordHash)) {
      if (logger) {
        logger.audit('admin_step_up_failure', { ip, action: 'add_share' });
      }
      return res.status(401).json({
        error: 'Password confirmation failed. Please enter your current vault password.'
      });
    }

    try {
      const result = await withEnvLock(async () => {
        const existingShares = Array.from(config.roots.values());
        const validation = validateCandidateShare(name, rawPath, {
          dataDir: config.dataDir,
          existingShares
        });

        if (!validation.valid) {
          return { status: 400, body: { error: validation.error } };
        }

        const newRootEntry = {
          name: validation.name,
          configuredPath: validation.configuredPath,
          realPath: validation.realPath
        };

        config.roots.set(validation.name, newRootEntry);
        writeStorageRootsToEnvSync(config.envPath, config.dataDir, config.roots);
        if (config.mountDir) {
          try {
            syncMountJunctions(config.roots, config.mountDir, logger);
          } catch (mountErr) {
            if (logger) logger.error('Failed to sync HomeVaultMount after adding share', mountErr);
          }
        }

        if (searchIndex && typeof searchIndex.reloadRoots === 'function') {
          await searchIndex.reloadRoots();
        }

        if (logger) {
          logger.audit('share_added', {
            ip,
            name: validation.name,
            path: validation.realPath
          });
        }

        return {
          status: 200,
          body: {
            added: { name: validation.name, path: validation.realPath },
            shares: formatSharesList()
          }
        };
      });

      return res.status(result.status).json(result.body);
    } catch (err) {
      if (logger) logger.error('Failed to add share', err);
      return res.status(500).json({ error: 'Failed to update shared folders configuration.' });
    }
  });

  app.post('/admin-api/shares/remove', async (req, res) => {
    const ip = req.socket.remoteAddress || '127.0.0.1';
    const { name, password } = req.body || {};
    const targetName = typeof name === 'string' ? name.trim() : '';

    // Step-up password verification required on every remove
    const stepUpPassword = typeof password === 'string' ? password : '';
    if (!verifyPasswordConstantTime(stepUpPassword, config.passwordHash)) {
      if (logger) {
        logger.audit('admin_step_up_failure', { ip, action: 'remove_share' });
      }
      return res.status(401).json({
        error: 'Password confirmation failed. Please enter your current vault password.'
      });
    }

    if (!targetName) {
      return res.status(400).json({ error: 'Share name is required.' });
    }

    try {
      const result = await withEnvLock(async () => {
        if (!config.roots.has(targetName)) {
          return { status: 404, body: { error: `Shared folder "${targetName}" was not found.` } };
        }

        if (config.roots.size <= 1) {
          return {
            status: 400,
            body: {
              error: 'Refusing to remove the last remaining shared folder. At least one shared folder must stay configured.'
            }
          };
        }

        const removedInfo = config.roots.get(targetName);
        config.roots.delete(targetName);
        writeStorageRootsToEnvSync(config.envPath, config.dataDir, config.roots);
        if (config.mountDir) {
          try {
            syncMountJunctions(config.roots, config.mountDir, logger);
          } catch (mountErr) {
            if (logger) logger.error('Failed to sync HomeVaultMount after removing share', mountErr);
          }
        }

        if (searchIndex && typeof searchIndex.reloadRoots === 'function') {
          await searchIndex.reloadRoots();
        }

        if (logger) {
          logger.audit('share_removed', {
            ip,
            name: targetName,
            path: removedInfo.realPath
          });
        }

        return {
          status: 200,
          body: {
            removed: targetName,
            shares: formatSharesList()
          }
        };
      });

      return res.status(result.status).json(result.body);
    } catch (err) {
      if (logger) logger.error('Failed to remove share', err);
      return res.status(500).json({ error: 'Failed to update shared folders configuration.' });
    }
  });

  app.use((_req, res) => {
    res.status(404).json({ error: 'Admin endpoint not found.' });
  });

  // Helper used only in automated tests to verify 15-minute session expiration
  function createSessionCookieForTest(customPayload = {}) {
    const payload = {
      authenticated: true,
      pwdFp: getPasswordFingerprint(config.passwordHash),
      iat: Date.now(),
      lastActive: Date.now(),
      sid: crypto.randomUUID(),
      ...customPayload
    };
    const encoded = Buffer.from(JSON.stringify(payload)).toString('base64');
    const Keygrip = require('keygrip');
    const kg = new Keygrip([adminKey]);
    const sig = kg.sign(`hv_admin_session=${encoded}`);
    return `hv_admin_session=${encoded}; hv_admin_session.sig=${sig}`;
  }

  function close() {
    return new Promise((resolve) => {
      server.close(() => resolve());
    });
  }

  return {
    app,
    server,
    close,
    createSessionCookieForTest
  };
}

module.exports = {
  createAdminServer,
  ADMIN_SESSION_MAX_AGE_MS
};
