'use strict';

// Minimal local reverse proxy that mimics `tailscale serve` in front of a throwaway instance.
// mode 'overwrite': drops any client-supplied X-Forwarded-* and sets X-Forwarded-For to the
//                   peer address (how tailscale serve behaves; see attack report).
// mode 'append'   : appends the peer to an existing X-Forwarded-For (classic nginx-style),
//                   used to show the app is safe under either proxy behaviour.
// The test-only header X-Mimic-Peer simulates different tailnet peers (100.x addresses),
// since every real local socket is 127.0.0.1. It is stripped before forwarding.

const http = require('node:http');
const { assertSafePort } = require('./harness');

function createProxyMimic({ listenPort, targetPort, mode = 'overwrite' }) {
  assertSafePort(listenPort);
  assertSafePort(targetPort);

  const server = http.createServer((req, res) => {
    const peer = String(req.headers['x-mimic-peer'] || req.socket.remoteAddress || '').replace(/^::ffff:/, '');
    const headers = { ...req.headers };
    delete headers['x-mimic-peer'];

    if (mode === 'overwrite') {
      delete headers['x-forwarded-for'];
      delete headers['x-forwarded-host'];
      delete headers['x-forwarded-proto'];
      delete headers.forwarded;
      headers['x-forwarded-for'] = peer;
    } else {
      headers['x-forwarded-for'] = headers['x-forwarded-for']
        ? `${headers['x-forwarded-for']}, ${peer}`
        : peer;
    }
    headers['x-forwarded-proto'] = 'https';
    headers['x-forwarded-host'] = req.headers.host;

    const upstream = http.request(
      { host: '127.0.0.1', port: targetPort, method: req.method, path: req.url, headers },
      (up) => {
        res.writeHead(up.statusCode, up.headers);
        up.pipe(res);
      }
    );
    upstream.on('error', () => {
      if (!res.headersSent) res.writeHead(502);
      res.end();
    });
    req.pipe(upstream);
  });

  return new Promise((resolve, reject) => {
    server.on('error', reject);
    server.listen(listenPort, '127.0.0.1', () => {
      resolve({
        port: listenPort,
        mode,
        close: () => new Promise((r) => server.close(() => r()))
      });
    });
  });
}

module.exports = { createProxyMimic };
