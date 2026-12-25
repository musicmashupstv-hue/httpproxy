// proxy.js — Single-file HTTP/HTTPS forward proxy (no package.json or dependencies needed)
// Run with: node proxy.js

const http = require('http');
const net = require('net');
const { URL } = require('url');

const PORT = Number(process.env.PORT) || 8080;
const AUTH_USER = process.env.PROXY_USER;
const AUTH_PASS = process.env.PROXY_PASS;

function isAuthorized(req) {
  if (!AUTH_USER || !AUTH_PASS) return true;
  const authHeader = req.headers['proxy-authorization'];
  if (!authHeader) return false;

  const [scheme, encoded] = authHeader.split(' ');
  if (scheme !== 'Basic' || !encoded) return false;

  const [user, pass] = Buffer.from(encoded, 'base64').toString().split(':');
  return user === AUTH_USER && pass === AUTH_PASS;
}

const server = http.createServer((clientReq, clientRes) => {
  if (!isAuthorized(clientReq)) {
    clientRes.writeHead(407, { 'Proxy-Authenticate': 'Basic realm="Proxy"' });
    return clientRes.end('Proxy Authentication Required');
  }

  // Health/wake check for hosts like Render when opened in a browser
  if (clientReq.url === '/' || clientReq.url === '/health') {
    clientRes.writeHead(200, { 'Content-Type': 'text/plain' });
    return clientRes.end('OK');
  }

  let targetUrl;
  try {
    targetUrl = new URL(clientReq.url);
  } catch {
    clientRes.writeHead(400);
    return clientRes.end('Invalid URL');
  }

  const options = {
    hostname: targetUrl.hostname,
    port: targetUrl.port || 80,
    path: targetUrl.pathname + targetUrl.search,
    method: clientReq.method,
    headers: { ...clientReq.headers },
  };
  delete options.headers['proxy-authorization'];
  delete options.headers['proxy-connection'];

  const proxyReq = http.request(options, (proxyRes) => {
    clientRes.writeHead(proxyRes.statusCode, proxyRes.headers);
    proxyRes.pipe(clientRes);
  });

  proxyReq.on('error', (err) => {
    clientRes.writeHead(502);
    clientRes.end(`Proxy Error: ${err.message}`);
  });

  clientReq.pipe(proxyReq);
});

// Handles HTTPS tunneling (CONNECT method)
server.on('connect', (req, clientSocket, head) => {
  if (!isAuthorized(req)) {
    clientSocket.write(
      'HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm="Proxy"\r\n\r\n'
    );
    return clientSocket.end();
  }

  const [hostname, port] = req.url.split(':');
  const serverSocket = net.connect(Number(port) || 443, hostname, () => {
    clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
    serverSocket.write(head);
    serverSocket.pipe(clientSocket);
    clientSocket.pipe(serverSocket);
  });

  serverSocket.on('error', () => {
    clientSocket.write('HTTP/1.1 502 Bad Gateway\r\n\r\n');
    clientSocket.end();
  });

  clientSocket.on('error', () => {
    serverSocket.end();
  });
  
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`HTTP/HTTPS Proxy running on port ${PORT}`);
});
