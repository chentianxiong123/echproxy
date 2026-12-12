// echproxy 协议级端到端测试：真实走一遍三种代理模式与管理端点。
//
// 用法：
//   node e2e/proxy-smoke.mjs http://127.0.0.1:10090
//   BASE=http://127.0.0.1:10090 node e2e/proxy-smoke.mjs
//
// 退出码：0=全通过，1=有项失败
import http from 'node:http';

const BASE = process.argv[2] || process.env.BASE || 'http://127.0.0.1:10090';
const results = [];
let failed = 0;
let skipped = 0;

const check = (name, ok, detail = '') => {
  results.push({ name, ok, detail });
  if (!ok) failed++;
};

// 外网不可达（DoH/系统 DNS 都被污染、runner 无外网）时，
// 与站点可达性相关的用例应跳过而不是判失败 —— e2e 测的是节点行为，不是外网。
const skipIfNetwork = (name, detail) => {
  const d = String(detail || '');
  if (/all IPs failed|no such host|timeout|TLS handshake timeout|dial tcp/i.test(d)) {
    results.push({ name, ok: true, skipped: true, detail: '外网不可达，跳过：' + d.slice(0, 80) });
    skipped++;
    return true;
  }
  return false;
};

// 1) 健康检查
try {
  const r = await fetch(`${BASE}/healthz`);
  const j = await r.json();
  check('GET /healthz', r.status === 200 && j.ok === true, `status=${r.status} version=${j.version} fingerprint=${j.fingerprint}`);
} catch (e) {
  check('GET /healthz', false, String(e.message).slice(0, 120));
}

// 2) CA 下载
try {
  const r = await fetch(`${BASE}/ca.pem`);
  const t = await r.text();
  check('GET /ca.pem', r.status === 200 && t.includes('BEGIN CERTIFICATE'), `status=${r.status} len=${t.length}`);
} catch (e) {
  check('GET /ca.pem', false, String(e.message).slice(0, 120));
}

// 3) 绝对 URI 正向代理：客户端直接发 GET https://host/path（Node/Bun fetch 模式）
try {
  const { statusCode, body } = await absoluteUriGet('https://example.com/');
  const okAbs = statusCode === 200 && body.length > 100;
  if (!okAbs && !skipIfNetwork('绝对 URI 代理 GET https://example.com/', body.slice(0, 200))) {
    check('绝对 URI 代理 GET https://example.com/', false, `status=${statusCode} len=${body.length}`);
  }
} catch (e) {
  check('绝对 URI 代理 GET https://example.com/', false, String(e.message).slice(0, 160));
}

// 4) CONNECT 隧道（裸 TCP：发 CONNECT 再 TLS 握手，用节点 CA 验签）
try {
  const net = await import('node:net');
  const { spawn } = await import('node:child_process');
  const ca = await (await fetch(`${BASE}/ca.pem`)).text();
  const fs = await import('node:fs');
  const caPath = '/tmp/echproxy-e2e-ca.pem';
  fs.writeFileSync(caPath, ca);
  const url = new URL(BASE);
  const host = url.hostname, port = Number(url.port || 80);
  await new Promise((resolve, reject) => {
    const sock = net.connect(port, host, () => {
      sock.write(`CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n`);
    });
    let buf = '';
    const to = setTimeout(() => { sock.destroy(); reject(new Error('CONNECT timeout')); }, 20000);
    sock.on('data', (d) => {
      buf += d.toString('latin1');
      if (!buf.includes('\r\n\r\n')) return;
      clearTimeout(to);
      const ok = buf.includes(' 200 ');
      sock.destroy();
      // 用 openssl 验证 TLS 能否通过节点 CA 建立（证明 CONNECT 真的建了隧道）
      const p = spawn('openssl', ['s_client', '-connect', `${host}:${port}`, '-CAfile', caPath,
        '-proxy', `${host}:${port}`, '-servername', 'example.com', '-brief'],
        { stdio: ['ignore', 'pipe', 'pipe'] });
      let out = '';
      p.stdout.on('data', (d) => { out += d.toString(); });
      p.stderr.on('data', (d) => { out += d.toString(); });
      p.on('close', () => {
        const tlsOk = /Verification: OK|Verification ok/i.test(out);
        resolve();
        const detail = `connect=${ok ? '200' : buf.split('\r\n')[0]} tls=${tlsOk ? 'OK' : 'FAIL'}`;
  if (!(ok && tlsOk) && !skipIfNetwork('CONNECT 隧道 + TLS 校验', detail + ' ' + out.slice(0, 120))) {
    check('CONNECT 隧道 + TLS 校验', false, detail);
  }
      });
      p.on('error', (e) => {
        resolve();
        check('CONNECT 隧道 + TLS 校验', false, 'openssl: ' + String(e.message).slice(0, 100));
      });
    });
    sock.on('error', (e) => { clearTimeout(to); reject(e); });
  });
} catch (e) {
  check('CONNECT 隧道 + TLS 校验', false, String(e.message).slice(0, 160));
}

// 5) SOCKS5 握手（若节点开了 socks 端口）
try {
  const net = await import('node:net');
  const url = new URL(BASE);
  const sock = net.connect(Number(url.port || 80), url.hostname);
  const res = await new Promise((resolve) => {
    let step = 0;
    let out = '';
    sock.on('connect', () => { sock.write(Buffer.from([0x05, 0x01, 0x00])); }); // 无认证
    sock.on('data', (d) => {
      out += d.toString('hex');
      if (step === 0 && d[0] === 0x05) { step = 1; resolve('SOCKS5 握手成功（节点同端口复用）'); sock.destroy(); }
      else if (step === 0) { resolve('SOCKS5 握手失败: ' + out); sock.destroy(); }
    });
    sock.on('error', (e) => resolve('SOCKS5 连接失败: ' + e.message));
    setTimeout(() => { resolve('SOCKS5 超时'); sock.destroy(); }, 5000);
  });
  check('SOCKS5 握手', res.includes('成功'), res.slice(0, 120));
} catch (e) {
  check('SOCKS5 握手', false, String(e.message).slice(0, 120));
}

console.log('\nechproxy 协议级 e2e:');
for (const r of results) {
  const mark = r.skipped ? '○' : (r.ok ? '✓' : '✗');
  console.log(`  ${mark} ${r.name}${r.detail ? ' — ' + r.detail : ''}`);
}
const extra = skipped > 0 ? `（${skipped} 项因外网不可达跳过）` : '';
console.log(failed === 0 ? `\n全部通过 ✅${extra}` : `\n${failed} 项失败 ❌${extra}`);
process.exit(failed === 0 ? 0 : 1);

// absoluteUriGet 通过代理发绝对 URI 请求（等价于 Node fetch 指定 proxy 的行为）
function absoluteUriGet(absURL) {
  const proxy = new URL(BASE);
  return new Promise((resolve, reject) => {
    const req = http.request({
      host: proxy.hostname,
      port: Number(proxy.port || 80),
      method: 'GET',
      path: absURL,                      // 绝对 URI
      headers: { 'user-agent': 'echproxy-e2e/1.0', host: new URL(absURL).host },
    }, (res) => {
      let body = '';
      res.on('data', (d) => { body += d.toString(); });
      res.on('end', () => resolve({ statusCode: res.statusCode, body }));
    });
    req.on('error', reject);
    req.setTimeout(25000, () => { req.destroy(new Error('timeout')); });
    req.end();
  });
}
