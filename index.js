// tkprobe: single-file zero-dependency VLESS-over-WebSocket probe (Node >=18)
const http = require('http');
const net = require('net');
const crypto = require('crypto');
const UUID = '4ec01b31-8244-4e74-af95-69f719b3a761';
const UUIDB = Buffer.from(UUID.replace(/-/g, ''), 'hex');
const PORT = parseInt(process.env.SERVER_PORT || process.env.PORT || '8080', 10);
const WSPATH = '/' + UUID;

const server = http.createServer((req, res) => {
  if (req.url === '/health') { res.writeHead(200, {'Content-Type':'text/plain'}); res.end('ok'); return; }
  res.writeHead(200, {'Content-Type':'text/plain'}); res.end('tkprobe ok\n');
});

function frameHeader(len, opcode) {
  let h;
  if (len < 126) { h = Buffer.alloc(2); h[1] = len; }
  else if (len < 65536) { h = Buffer.alloc(4); h[1] = 126; h.writeUInt16BE(len, 2); }
  else { h = Buffer.alloc(10); h[1] = 127; h.writeBigUInt64BE(BigInt(len), 2); }
  h[0] = 0x80 | opcode;
  return h;
}
function sendFrame(sock, data, opcode = 2) {
  if (sock.destroyed) return;
  sock.write(Buffer.concat([frameHeader(data.length, opcode), data]));
}

server.on('upgrade', (req, sock, head) => {
  if (req.url !== WSPATH) { sock.destroy(); return; }
  const key = req.headers['sec-websocket-key'];
  if (!key) { sock.destroy(); return; }
  const accept = crypto.createHash('sha1').update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
  sock.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ' + accept + '\r\n\r\n');
  let buf = Buffer.alloc(0), frags = [], target = null, vlessDone = false, early = [];
  function handleVless(msg) {
    try {
      if (msg.length < 24) { sock.destroy(); return; }
      if (!msg.subarray(1, 17).equals(UUIDB)) { sock.destroy(); return; }
      let i = 17;
      const opt = msg[i]; i += 1 + opt;
      const cmd = msg[i]; i += 1;
      if (cmd !== 1) { sock.destroy(); return; }
      const port = msg.readUInt16BE(i); i += 2;
      const at = msg[i]; i += 1;
      let host;
      if (at === 1) { host = [...msg.subarray(i, i + 4)].join('.'); i += 4; }
      else if (at === 2) { const l = msg[i]; i += 1; host = msg.subarray(i, i + l).toString(); i += l; }
      else if (at === 3) { const b = msg.subarray(i, i + 16); const parts = []; for (let j = 0; j < 16; j += 2) parts.push(b.readUInt16BE(j).toString(16)); host = parts.join(':'); i += 16; }
      else { sock.destroy(); return; }
      const rest = msg.subarray(i);
      target = net.connect(port, host, () => {
        if (rest.length) target.write(rest);
        for (const e of early) target.write(e);
        early = [];
      });
      let first = true;
      target.on('data', (chunk) => {
        if (first) { first = false; sendFrame(sock, Buffer.concat([Buffer.from([msg[0], 0]), chunk])); }
        else sendFrame(sock, chunk);
      });
      target.on('error', () => sock.destroy());
      target.on('close', () => sock.destroy());
      vlessDone = true;
    } catch (e) { sock.destroy(); }
  }
  sock.on('data', (data) => {
    buf = Buffer.concat([buf, data]);
    while (true) {
      if (buf.length < 2) return;
      const fin = (buf[0] & 0x80) !== 0, op = buf[0] & 0x0f, masked = (buf[1] & 0x80) !== 0;
      let len = buf[1] & 0x7f, off = 2;
      if (len === 126) { if (buf.length < 4) return; len = buf.readUInt16BE(2); off = 4; }
      else if (len === 127) { if (buf.length < 10) return; len = Number(buf.readBigUInt64BE(2)); off = 10; }
      let mask;
      if (masked) { if (buf.length < off + 4) return; mask = buf.subarray(off, off + 4); off += 4; }
      if (buf.length < off + len) return;
      let payload = Buffer.from(buf.subarray(off, off + len));
      if (masked) for (let j = 0; j < payload.length; j++) payload[j] ^= mask[j % 4];
      buf = buf.subarray(off + len);
      if (op === 9) { sendFrame(sock, payload, 10); continue; }
      if (op === 8) { sock.end(); return; }
      if (op === 0 || op === 1 || op === 2) {
        frags.push(payload);
        if (!fin) continue;
        const msg = Buffer.concat(frags); frags = [];
        if (!vlessDone) handleVless(msg);
        else if (target && !target.destroyed) target.write(msg);
        else early.push(msg);
      }
    }
  });
  sock.on('error', () => { if (target) target.destroy(); });
  sock.on('close', () => { if (target) target.destroy(); });
});

server.listen(PORT, '0.0.0.0', () => console.log('tkprobe listening on ' + PORT));
