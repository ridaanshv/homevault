'use strict';

const fs = require('node:fs');
const path = require('node:path');

const DEFAULT_MAX_BYTES = 5 * 1024 * 1024;
const MAX_ROTATED_FILES = 3;

function rotateIfNeeded(filePath, maxBytes) {
  try {
    if (!fs.existsSync(filePath)) return;
    const stats = fs.statSync(filePath);
    if (stats.size < maxBytes) return;

    for (let i = MAX_ROTATED_FILES - 1; i >= 1; i--) {
      const older = `${filePath}.${i}`;
      const newer = `${filePath}.${i + 1}`;
      if (fs.existsSync(older)) {
        fs.renameSync(older, newer);
      }
    }
    fs.renameSync(filePath, `${filePath}.1`);
  } catch (_) {
    // Never crash application flow due to log rotation errors.
  }
}

function createLogger(dataDir, options = {}) {
  const logsDir = path.join(dataDir, 'logs');
  fs.mkdirSync(logsDir, { recursive: true });

  const auditPath = path.join(logsDir, 'audit.jsonl');
  const appLogPath = path.join(logsDir, 'app.log');
  const maxBytes = options.maxBytes || DEFAULT_MAX_BYTES;

  function writeLine(filePath, line) {
    try {
      rotateIfNeeded(filePath, maxBytes);
      fs.appendFileSync(filePath, line + '\n', { encoding: 'utf8', mode: 0o600 });
    } catch (_) {
      // Fallback ignored to keep request handling resilient.
    }
  }

  const auditRateLimiter = new Map();
  const AUDIT_WINDOW_MS = 10000;
  const AUDIT_MAX_PER_WINDOW = 100;

  function audit(event, details = {}) {
    const ip = details && details.ip ? String(details.ip) : 'no-ip';
    const key = `${event}:${ip}`;
    const now = Date.now();
    let limiter = auditRateLimiter.get(key);
    if (!limiter || now - limiter.windowStart > AUDIT_WINDOW_MS) {
      if (limiter && limiter.suppressed > 0) {
        writeLine(auditPath, JSON.stringify({
          ts: new Date().toISOString(),
          event: `${event}_aggregated`,
          ip,
          suppressedCount: limiter.suppressed
        }));
      }
      limiter = { count: 1, windowStart: now, suppressed: 0 };
      auditRateLimiter.set(key, limiter);
    } else {
      limiter.count++;
      if (limiter.count > AUDIT_MAX_PER_WINDOW) {
        limiter.suppressed++;
        return;
      }
    }

    const entry = {
      ts: new Date().toISOString(),
      event,
      ...details
    };
    writeLine(auditPath, JSON.stringify(entry));
  }

  function info(message, meta = {}) {
    const entry = {
      ts: new Date().toISOString(),
      level: 'info',
      message,
      ...meta
    };
    writeLine(appLogPath, JSON.stringify(entry));
  }

  function warn(message, meta = {}) {
    const entry = {
      ts: new Date().toISOString(),
      level: 'warn',
      message,
      ...meta
    };
    writeLine(appLogPath, JSON.stringify(entry));
  }

  function error(message, err) {
    const entry = {
      ts: new Date().toISOString(),
      level: 'error',
      message,
      error: err ? String(err.message || err) : undefined
    };
    writeLine(appLogPath, JSON.stringify(entry));
  }

  return {
    audit,
    info,
    warn,
    error,
    auditPath,
    appLogPath
  };
}

module.exports = {
  createLogger
};
