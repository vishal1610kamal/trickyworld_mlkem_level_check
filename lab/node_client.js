// Connect with Node's bundled OpenSSL using an OpenSSL group string, print what it negotiated.
// Usage: node lab/node_client.js <port> '<groups>'
'use strict';
const tls = require('tls');
const [port, groups] = process.argv.slice(2);
const s = tls.connect({ host: '127.0.0.1', port: Number(port), servername: 'localhost', ecdhCurve: groups,
                        rejectUnauthorized: false, minVersion: 'TLSv1.3' }, () => {
  const k = s.getEphemeralKeyInfo();
  console.log(`connected ${s.getProtocol()} key exchange ${k && k.name ? k.name : JSON.stringify(k)}`);
  s.end();
});
s.on('error', (e) => { console.log(`error ${e.code || ''} ${e.message}`); });
