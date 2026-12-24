const express = require('express');
const http = require('http');
const path = require('path');
const { WebSocketServer } = require('ws');

const connectionRoutes = require('./routes/connection');
const logRoutes = require('./routes/logs');
const TailManager = require('./ws/tailManager');
const {
  LOCAL_HOST,
  isAllowedOrigin,
  isLoopbackRemoteAddress,
  requireLocalOrigin,
  buildContentSecurityPolicy
} = require('./security/localOrigin');

const PUBLIC_DIRECTORY = path.join(__dirname, '..', 'public');

/**
 * The whole local service as an http.Server that is not yet listening:
 * static UI, the /api routes and the /ws/tail socket, all restricted to the
 * local browser UI.
 *
 * `signals` is passed to every signal detector (see src/logs/signals.js).
 */
function createSentinelServer({ savedTenants, signals = {} }) {
  const app = express();
  const server = http.createServer(app);
  const wss = new WebSocketServer({ noServer: true });

  app.use(express.json());
  app.use((req, res, next) => {
    res.setHeader('Content-Security-Policy', buildContentSecurityPolicy(req.socket.localPort));
    next();
  });
  app.use(express.static(PUBLIC_DIRECTORY));

  app.use('/api', requireLocalOrigin, connectionRoutes.createRouter({ savedTenants }));
  app.use('/api', requireLocalOrigin, logRoutes.createRouter({ savedTenants, signals }));

  wss.on('connection', (ws) => {
    new TailManager(ws, { openClient: (tenantId) => savedTenants.openClient(tenantId), signals });
  });

  server.on('upgrade', (req, socket, head) => {
    let requestPath;
    try {
      requestPath = new URL(req.url, `http://${LOCAL_HOST}`).pathname;
    } catch {
      socket.destroy();
      return;
    }

    if (requestPath !== '/ws/tail' ||
        !isLoopbackRemoteAddress(req.socket.remoteAddress) ||
        !isAllowedOrigin(req.headers.origin, server.address()?.port)) {
      socket.destroy();
      return;
    }

    wss.handleUpgrade(req, socket, head, (ws) => {
      wss.emit('connection', ws, req);
    });
  });

  return server;
}

module.exports = { createSentinelServer, LOCAL_HOST };
