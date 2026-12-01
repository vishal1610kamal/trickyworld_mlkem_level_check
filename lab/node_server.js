// A local TLS server on Node's bundled OpenSSL, for testing pqlevel and the group strings it recommends.
// Usage: node lab/node_server.js <port|0> <ecdhCurve string|auto> <dir with key.pem and cert.pem>
// Prints "ready <port>" once listening on 127.0.0.1. Each connection gets "ok" and is closed.
'use strict';
const tls = require('tls');
const fs = require('fs');
const path = require('path');

const [port, groups, dir] = process.argv.slice(2);
const server = tls.createServer({
  key: fs.readFileSync(path.join(dir, 'key.pem')),
  cert: fs.readFileSync(path.join(dir, 'cert.pem')),
  ecdhCurve: groups,
  minVersion: 'TLSv1.2',
}, (socket) => socket.end('ok\n'));
server.on('tlsClientError', () => {});
server.listen(Number(port), '127.0.0.1', () => {
  console.log(`ready ${server.address().port} openssl ${process.versions.openssl}`);
});
