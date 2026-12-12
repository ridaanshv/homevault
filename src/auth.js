'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const cookieSession = require('cookie-session');
const rateLimit = require('express-rate-limit');

const SCRYPT_KEYLEN = 64;
const DUMMY_SALT = Buffer.alloc(16, 0x42);
const DUMMY_HASH = crypto.scryptSync('dummy-password-for-timing', DUMMY_SALT, SCRYPT_KEYLEN);
const SESSION_MAX_AGE_MS = 7 * 24 * 60 * 60 * 1000;

function createSessionRevocationManager(dataDir, logger) {
  const revocationFile = path.join(dataDir, 'revoked_sessions.json');
  const revoked = new Map();

  function prune() {
    const now = Date.now();
    for (const [sid, expiresAt] of revoked.entries()) {
      if (expiresAt <= now) {
        revoked.delete(sid);
      }
    }
  }

  function load() {
    try {
      if (fs.existsSync(revocationFile)) {
        const content = fs.readFileSync(revocationFile, 'utf8');
        const data = JSON.parse(content);
        if (Array.isArray(data)) {
          const now = Date.now();
          for (const item of data) {
            if (item && typeof item.sid === 'string' && typeof item.expiresAt === 'number') {
              if (item.expiresAt > now) {
                revoked.set(item.sid, item.expiresAt);
              }
            }
          }
        }
      }
    } catch (err) {
      if (logger) logger.warn('Failed to load revoked_sessions.json', { error: err.message });
    }
  }

  function save() {
    prune();
    const data = [];
    for (const [sid, expiresAt] of revoked.entries()) {
      data.push({ sid, expiresAt });
    }
    const tmp = `${revocationFile}.${process.pid}.${Date.now()}.tmp`;
    try {
      fs.mkdirSync(path.dirname(revocationFile), { recursive: true });
      fs.writeFileSync(tmp, JSON.stringify(data, null, 2), 'utf8');
      try {
        fs.renameSync(tmp, revocationFile);
      } catch (_) {
        fs.copyFileSync(tmp, revocationFile);
        try { fs.unlinkSync(tmp); } catch (_) {}
      }
    } catch (err) {
      try { if (fs.existsSync(tmp)) fs.unlinkSync(tmp); } catch (_) {}
      if (logger) logger.warn('Failed to save revoked_sessions.json', { error: err.message });
    }
  }

  load();

  return {
    revoke(sid, iat) {
      if (!sid || typeof sid !== 'string') return;
      const sessionIat = typeof iat === 'number' && iat > 0 ? iat : Date.now();
      const expiresAt = sessionIat + SESSION_MAX_AGE_MS;
      revoked.set(sid, expiresAt);
      save();
    },
    isRevoked(sid) {
      if (!sid || typeof sid !== 'string') return false;
      const expiresAt = revoked.get(sid);
      if (!expiresAt) return false;
      if (expiresAt <= Date.now()) {
        revoked.delete(sid);
        return false;
      }
      return true;
    }
  };
}

function hashPassword(password, saltHex) {
  const salt = saltHex ? Buffer.from(saltHex, 'hex') : crypto.randomBytes(16);
  const derived = crypto.scryptSync(password, salt, SCRYPT_KEYLEN);
  return `${salt.toString('hex')}:${derived.toString('hex')}`;
}

function verifyPasswordConstantTime(candidatePassword, storedHashString) {
  if (typeof candidatePassword !== 'string' || candidatePassword.length === 0 || candidatePassword.length > 512) {
    crypto.scryptSync('invalid-candidate', DUMMY_SALT, SCRYPT_KEYLEN);
    crypto.timingSafeEqual(DUMMY_HASH, DUMMY_HASH);
    return false;
  }

  const parts = typeof storedHashString === 'string' ? storedHashString.split(':') : [];
  if (parts.length !== 2) {
    crypto.scryptSync(candidatePassword, DUMMY_SALT, SCRYPT_KEYLEN);
    crypto.timingSafeEqual(DUMMY_HASH, DUMMY_HASH);
    return false;
  }

  let saltBuf;
  let storedBuf;
  try {
    saltBuf = Buffer.from(parts[0], 'hex');
    storedBuf = Buffer.from(parts[1], 'hex');
  } catch (_) {
    crypto.scryptSync(candidatePassword, DUMMY_SALT, SCRYPT_KEYLEN);
    crypto.timingSafeEqual(DUMMY_HASH, DUMMY_HASH);
    return false;
  }

  const computedBuf = crypto.scryptSync(candidatePassword, saltBuf, SCRYPT_KEYLEN);
  if (computedBuf.length !== storedBuf.length) {
    crypto.timingSafeEqual(DUMMY_HASH, DUMMY_HASH);
    return false;
  }

  return crypto.timingSafeEqual(computedBuf, storedBuf);
}

function getPasswordFingerprint(passwordHash) {
  return crypto.createHash('sha256').update(String(passwordHash)).digest('hex').slice(0, 32);
}

function createAuthMiddleware(config, logger) {
  const revocationManager = createSessionRevocationManager(config.dataDir, logger);

  const sessionMiddleware = cookieSession({
    name: 'hv_session',
    keys: [config.sessionSecret],
    maxAge: 7 * 24 * 60 * 60 * 1000,
    httpOnly: true,
    secure: true,
    sameSite: 'lax',
    path: '/'
  });

  // Reverse-proxy client IP handling:
  // If request arrived directly on loopback (not through a TLS reverse proxy like Tailscale Serve),
  // strip any client-supplied X-Forwarded-For header so direct loopback connections cannot rotate IPs.
  function ensureLoopbackSecureProto(req, _res, next) {
    if (!req.headers['x-forwarded-proto'] || req.headers['x-forwarded-proto'] !== 'https') {
      delete req.headers['x-forwarded-for'];
      delete req.headers['x-forwarded-host'];
      req.headers['x-forwarded-proto'] = 'https';
    }
    next();
  }

  const clientFailureHistory = new Map(); // ip -> { count, resetAt }

  function loginSlowDown(req, _res, next) {
    const ip = req.ip || req.socket.remoteAddress || 'unknown';
    const now = Date.now();
    const entry = clientFailureHistory.get(ip);
    if (!entry || entry.resetAt <= now) {
      return next();
    }
    // Non-locking progressive delay per client: after 2 failures, delay up to 1500ms
    if (entry.count >= 2) {
      const delayMs = Math.min((entry.count - 1) * 300, 1500);
      return setTimeout(next, delayMs);
    }
    next();
  }

  function recordLoginFailure(ip) {
    if (!ip) return;
    const now = Date.now();
    const entry = clientFailureHistory.get(ip);
    if (!entry || entry.resetAt <= now) {
      clientFailureHistory.set(ip, { count: 1, resetAt: now + 15 * 60 * 1000 });
    } else {
      entry.count += 1;
      entry.resetAt = now + 15 * 60 * 1000;
    }
  }

  function clearLoginFailure(ip) {
    if (!ip) return;
    clientFailureHistory.delete(ip);
  }

  const ipLoginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 5,
    skipSuccessfulRequests: true,
    standardHeaders: true,
    legacyHeaders: false,
    validate: false,
    handler: (req, res) => {
      logger.audit('login_rate_limited_ip', { ip: req.ip });
      res.status(429).json({
        error: 'Too many failed sign-in attempts from this device. Try again in 15 minutes.'
      });
    }
  });

  function requireCsrf(req, res, next) {
    if (req.method === 'GET' || req.method === 'HEAD' || req.method === 'OPTIONS') {
      return next();
    }
    const csrfHeader = req.headers['x-vault-csrf'];
    const requestedWith = req.headers['x-requested-with'];
    if (csrfHeader !== '1' && requestedWith !== 'HomeVault') {
      logger.audit('csrf_missing', { ip: req.ip, method: req.method, path: req.path });
      return res.status(403).json({
        error: 'Missing required CSRF protection header'
      });
    }

    const origin = req.headers.origin;
    if (origin) {
      const hostHeader = req.headers['x-forwarded-host'] || req.headers.host || '';
      if (origin === 'null') {
        logger.audit('csrf_origin_null', {
          ip: req.ip,
          method: req.method,
          path: req.path,
          origin,
          hostHeader
        });
        return res.status(403).json({ error: 'Null origin is not allowed' });
      }
      try {
        const originUrl = new URL(origin);
        let currentHost = '';
        try {
          const dummyUrl = new URL(`http://${hostHeader}`);
          currentHost = dummyUrl.hostname.toLowerCase();
        } catch (_) {
          currentHost = hostHeader.split(':')[0].toLowerCase();
        }
        const originHost = originUrl.hostname.toLowerCase();

        let baseHost = '';
        if (config.baseUrl) {
          try { baseHost = new URL(config.baseUrl).hostname.toLowerCase(); } catch (_) {}
        }

        const isAllowed = originHost === currentHost ||
          originHost === '127.0.0.1' ||
          originHost === 'localhost' ||
          (baseHost && originHost === baseHost);

        if (!isAllowed) {
          logger.audit('csrf_origin_rejected', {
            ip: req.ip,
            method: req.method,
            path: req.path,
            origin,
            originHost,
            hostHeader,
            currentHost
          });
          return res.status(403).json({ error: 'Cross-origin request rejected' });
        }
      } catch (_) {
        logger.audit('csrf_origin_invalid', {
          ip: req.ip,
          method: req.method,
          path: req.path,
          origin,
          hostHeader
        });
        return res.status(403).json({ error: 'Invalid Origin header' });
      }
    }

    return next();
  }

  function isSessionValid(req) {
    if (!req.session || req.session.authenticated !== true) {
      return false;
    }
    if (typeof req.session.iat !== 'number' || Number.isNaN(req.session.iat)) {
      return false;
    }
    const now = Date.now();
    if (req.session.iat > now + 60 * 1000 || (now - req.session.iat) > SESSION_MAX_AGE_MS) {
      return false;
    }
    if (req.session.sid && revocationManager.isRevoked(req.session.sid)) {
      return false;
    }
    const expectedFp = getPasswordFingerprint(config.passwordHash);
    return req.session.pwdFp === expectedFp;
  }

  function requireAuth(req, res, next) {
    if (!isSessionValid(req)) {
      req.session = null;
      logger.audit('unauth_access', { ip: req.ip, method: req.method, path: req.path });
      return res.status(401).json({
        error: 'Session expired or not signed in'
      });
    }
    return next();
  }

  return {
    ensureLoopbackSecureProto,
    sessionMiddleware,
    ipLoginLimiter,
    globalLoginLimiter: loginSlowDown,
    loginSlowDown,
    recordLoginFailure,
    clearLoginFailure,
    requireCsrf,
    requireAuth,
    isSessionValid,
    revokeSession: (sid, iat) => revocationManager.revoke(sid, iat)
  };
}

module.exports = {
  hashPassword,
  verifyPasswordConstantTime,
  getPasswordFingerprint,
  createAuthMiddleware
};
