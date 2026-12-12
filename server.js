'use strict';

const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');
const { execFile } = require('node:child_process');
const dotenv = require('dotenv');

// Optional "--env <file>" lets manage-shares.ps1 and tests run an instance with a separate config.
function resolveEnvPath(argv) {
  const idx = argv.indexOf('--env');
  if (idx !== -1 && argv[idx + 1]) {
    return path.resolve(argv[idx + 1]);
  }
  return path.join(__dirname, '.env');
}

const envPath = resolveEnvPath(process.argv);
if (fs.existsSync(envPath)) {
  dotenv.config({ path: envPath, override: true });
}

const { loadConfig } = require('./src/config');
const { createApp } = require('./src/app');
const { createAdminServer } = require('./src/admin');

function checkTailscaleServeAdminExposure(adminPort, logger) {
  execFile('tailscale', ['serve', 'status'], { timeout: 4000, windowsHide: true }, (err, stdout) => {
    if (err || !stdout) return;
    const portPattern = new RegExp(`(:|\\b)${adminPort}\\b`);
    if (portPattern.test(String(stdout))) {
      const warnMsg = `[SECURITY WARNING] ADMIN_PORT (${adminPort}) appears in "tailscale serve status"! Never run tailscale serve or tailscale funnel for the admin port.`;
      console.warn(warnMsg);
      if (logger) {
        logger.warn(warnMsg, { adminPort });
      }
    }
  });
}

function runStartupSelfCheck() {
  if (!fs.existsSync(envPath)) {
    console.error('[Home Vault Startup Check Failed]');
    console.error('Missing .env configuration file in project root.');
    console.error('Fix: Run "npm run set-password", then run manage-shares.ps1 to choose the folders to share.');
    process.exit(1);
  }

  let config;
  try {
    config = loadConfig();
  } catch (err) {
    console.error('[Home Vault Startup Check Failed]');
    console.error(err.message);
    process.exit(1);
  }

  return config;
}

function startServer() {
  const config = runStartupSelfCheck();
  config.envPath = envPath;
  const { app, logger, searchIndex, closeResources } = createApp(config);

  process.on('unhandledRejection', (reason) => {
    logger.error('Unhandled promise rejection', reason);
  });

  process.on('uncaughtException', (err) => {
    logger.error('Uncaught exception', err);
  });

  const server = http.createServer(app);
  server.headersTimeout = 15000;
  server.requestTimeout = 300000;
  server.keepAliveTimeout = 5000;

  let adminBundle = null;
  if (config.adminEnabled !== false) {
    adminBundle = createAdminServer(config, { logger, searchIndex });
    adminBundle.server.on('error', (err) => {
      logger.error(`Admin HTTP server error on port ${config.adminPort}`, err);
    });
    adminBundle.server.listen(config.adminPort, '127.0.0.1', () => {
      const actualAdminPort = adminBundle.server.address().port;
      config.adminPort = actualAdminPort;
      const adminUrl = `http://127.0.0.1:${actualAdminPort}`;
      logger.info('Home Vault server-only admin listening', { address: adminUrl });
      console.log(`Home Vault Admin (server-only) listening on ${adminUrl}`);
      checkTailscaleServeAdminExposure(actualAdminPort, logger);
    });
  }

  server.on('error', (err) => {
    if (err && err.code === 'EADDRINUSE') {
      console.error(`[Home Vault Startup Check Failed] Port ${config.port} on 127.0.0.1 is already in use.`);
      console.error(
        `Fix: Stop the other process using port ${config.port} (run "Get-NetTCPConnection -LocalPort ${config.port}" in PowerShell) or change PORT in .env.`
      );
      logger.error(`Port ${config.port} already in use`, err);
      process.exit(1);
    }
    logger.error('HTTP server error', err);
  });

  server.listen(config.port, '127.0.0.1', () => {
    const rootsSummary = config.roots.size > 0
      ? Array.from(config.roots.entries())
          .map(([name, info]) => `${name} -> ${info.realPath}`)
          .join(', ')
      : 'None (Run manage-shares.ps1 on the server PC to choose folders to share)';
    logger.info('Home Vault server listening', {
      address: `http://127.0.0.1:${config.port}`,
      roots: rootsSummary
    });
    console.log(`Home Vault listening on http://127.0.0.1:${config.port}`);
    console.log(`Configured drives: ${rootsSummary}`);
  });

  function gracefulShutdown() {
    closeResources();
    const closeMain = () => {
      server.close(() => {
        process.exit(0);
      });
    };
    if (adminBundle) {
      adminBundle.close().then(closeMain, closeMain);
    } else {
      closeMain();
    }
  }

  process.on('SIGINT', gracefulShutdown);
  process.on('SIGTERM', gracefulShutdown);

  return server;
}

if (require.main === module) {
  startServer();
}

module.exports = {
  startServer
};
