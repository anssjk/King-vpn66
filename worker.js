// KING VPN panel + tunnel for Cloudflare Workers.
//
// One Worker is the whole backend: the panel API and the tunnel that carries the traffic:
//   /vl  VLESS   over WebSocket + TLS        (group "vless")
//   /vh  VLESS   over WebSocket + early data (group "vless-hu")
//   /vm  VMess   over WebSocket + TLS        (group "vmess")
//   /tr  Trojan  over WebSocket + TLS        (group "trojan")
//   /token /admin /api/*  — same API the app already uses (kv1.<origin>.<token> codes).
//
// Secrets / bindings:  ADMIN_KEY (secret, required) · DB (KV namespace, optional: admin-added
// servers) · CLEAN_IPS (optional, comma list: adds one extra VLESS link per clean IP) ·
// PUBLIC_URL (optional: custom domain).
import { connect } from 'cloudflare:sockets';

const enc = new TextEncoder();
const GROUPS = ['trojan', 'vless', 'vmess', 'vless-hu'];
const VMESS_MAGIC = 'c48619fe-8f02-49e0-b9e9-edf763e17e21';

// ---------------------------------------------------------------- bytes helpers
const hex = (u8) => Array.from(u8, (b) => b.toString(16).padStart(2, '0')).join('');
const fromHex = (s) => Uint8Array.from(s.match(/../g) || [], (h) => parseInt(h, 16));
function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}
const b64url = (str) => btoa(str).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
function fromB64url(s) {
  s = s.replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  const bin = atob(s);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}
const sha256 = async (b) => new Uint8Array(await crypto.subtle.digest('SHA-256', b));

async function hmacHex(key, text) {
  const k = await crypto.subtle.importKey('raw', enc.encode(key || 'king-vpn'), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return hex(new Uint8Array(await crypto.subtle.sign('HMAC', k, enc.encode(text))));
}

// ---------------------------------------------------------------- SHA-224 (Trojan)
const K256 = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);
const IV224 = [0xc1059ed8, 0x367cd507, 0x3070dd17, 0xf70e5939, 0xffc00b31, 0x68581511, 0x64f98fa7, 0xbefa4fa4];
function sha224Hex(text) {
  const msg = enc.encode(text);
  const len = msg.length;
  const total = (((len + 9 + 63) >> 6) << 6);
  const buf = new Uint8Array(total);
  buf.set(msg);
  buf[len] = 0x80;
  const dv = new DataView(buf.buffer);
  dv.setUint32(total - 8, Math.floor((len * 8) / 4294967296));
  dv.setUint32(total - 4, (len * 8) >>> 0);
  const h = Uint32Array.from(IV224);
  const w = new Uint32Array(64);
  const rotr = (x, n) => (x >>> n) | (x << (32 - n));
  for (let off = 0; off < total; off += 64) {
    for (let i = 0; i < 16; i += 1) w[i] = dv.getUint32(off + i * 4);
    for (let i = 16; i < 64; i += 1) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let [a, b, c, d, e, f, g, hh] = h;
    for (let i = 0; i < 64; i += 1) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (hh + S1 + ch + K256[i] + w[i]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      hh = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h[0] = (h[0] + a) >>> 0; h[1] = (h[1] + b) >>> 0; h[2] = (h[2] + c) >>> 0; h[3] = (h[3] + d) >>> 0;
    h[4] = (h[4] + e) >>> 0; h[5] = (h[5] + f) >>> 0; h[6] = (h[6] + g) >>> 0; h[7] = (h[7] + hh) >>> 0;
  }
  return Array.from(h.slice(0, 7), (x) => x.toString(16).padStart(8, '0')).join('');
}

// ---------------------------------------------------------------- identity (derived from ADMIN_KEY)
const idCache = new Map();
async function identity(env) {
  const key = env.ADMIN_KEY || '';
  if (idCache.has(key)) return idCache.get(key);
  const h = (await hmacHex(key, 'uuid')).slice(0, 32).split('');
  h[12] = '4';
  h[16] = '8';
  const x = h.join('');
  const uuid = `${x.slice(0, 8)}-${x.slice(8, 12)}-${x.slice(12, 16)}-${x.slice(16, 20)}-${x.slice(20, 32)}`;
  const uuidBytes = fromHex(x);
  const password = (await hmacHex(key, 'trojan')).slice(0, 24);
  const cmdKey = new Uint8Array(await crypto.subtle.digest('MD5', concat(uuidBytes, enc.encode(VMESS_MAGIC))));
  const id = { uuid, uuidBytes, password, trojanHash: sha224Hex(password), cmdKey };
  idCache.set(key, id);
  return id;
}

// ---------------------------------------------------------------- VLESS
function readAddr(buf, i, kinds) {
  const t = buf[i];
  i += 1;
  if (t === kinds.v4) return { addr: Array.from(buf.slice(i, i + 4)).join('.'), next: i + 4 };
  if (t === kinds.domain) {
    const n = buf[i];
    return { addr: new TextDecoder().decode(buf.slice(i + 1, i + 1 + n)), next: i + 1 + n };
  }
  if (t === kinds.v6) {
    const parts = [];
    for (let k = 0; k < 8; k += 1) parts.push(((buf[i + k * 2] << 8) | buf[i + k * 2 + 1]).toString(16));
    return { addr: parts.join(':'), next: i + 16 };
  }
  throw new Error('bad address type');
}

function parseVless(buf, id) {
  if (buf.length < 24) throw new Error('short');
  for (let k = 0; k < 16; k += 1) if (buf[1 + k] !== id.uuidBytes[k]) throw new Error('bad uuid');
  let i = 18 + buf[17];
  const cmd = buf[i];
  i += 1;
  if (cmd !== 1) throw new Error('only TCP');
  const port = (buf[i] << 8) | buf[i + 1];
  i += 2;
  const { addr, next } = readAddr(buf, i, { v4: 1, domain: 2, v6: 3 });
  return { addr, port, payload: buf.slice(next), resp: Uint8Array.of(buf[0], 0) };
}

// ---------------------------------------------------------------- Trojan
function parseTrojan(buf, id) {
  if (buf.length < 62) throw new Error('short');
  if (new TextDecoder().decode(buf.slice(0, 56)) !== id.trojanHash) throw new Error('bad password');
  let i = 58;
  if (buf[i] !== 1) throw new Error('only TCP');
  i += 1;
  const { addr, next } = readAddr(buf, i, { v4: 1, domain: 3, v6: 4 });
  const port = (buf[next] << 8) | buf[next + 1];
  return { addr, port, payload: buf.slice(next + 4), resp: null };
}

// ---------------------------------------------------------------- VMess (AEAD, security "zero")
function makeHmac(keyBytes, hash) {
  return async (msg) => {
    let k = keyBytes;
    if (k.length > 64) k = await hash(k);
    const ipad = new Uint8Array(64).fill(0x36);
    const opad = new Uint8Array(64).fill(0x5c);
    for (let i = 0; i < k.length; i += 1) { ipad[i] ^= k[i]; opad[i] ^= k[i]; }
    return hash(concat(opad, await hash(concat(ipad, msg))));
  };
}
async function kdf(key, ...path) {
  let h = makeHmac(enc.encode('VMess AEAD KDF'), sha256);
  for (const p of path) h = makeHmac(typeof p === 'string' ? enc.encode(p) : p, h);
  return h(key);
}
async function gcm(mode, key, iv, data, aad) {
  const k = await crypto.subtle.importKey('raw', key, 'AES-GCM', false, [mode]);
  const params = { name: 'AES-GCM', iv, tagLength: 128, ...(aad ? { additionalData: aad } : {}) };
  return new Uint8Array(await crypto.subtle[mode](params, k, data));
}
function fnv1a(bytes) {
  let h = 0x811c9dc5;
  for (const b of bytes) { h ^= b; h = Math.imul(h, 0x01000193) >>> 0; }
  return h >>> 0;
}

async function parseVmess(buf, id) {
  if (buf.length < 61) throw new Error('short');
  const authId = buf.slice(0, 16);
  const nonce = buf.slice(34, 42);
  const lenKey = (await kdf(id.cmdKey, 'VMess Header AEAD Key_Length', authId, nonce)).slice(0, 16);
  const lenIv = (await kdf(id.cmdKey, 'VMess Header AEAD Nonce_Length', authId, nonce)).slice(0, 12);
  const lenPlain = await gcm('decrypt', lenKey, lenIv, buf.slice(16, 34), authId);
  const hdrLen = (lenPlain[0] << 8) | lenPlain[1];
  const hdrKey = (await kdf(id.cmdKey, 'VMess Header AEAD Key', authId, nonce)).slice(0, 16);
  const hdrIv = (await kdf(id.cmdKey, 'VMess Header AEAD Nonce', authId, nonce)).slice(0, 12);
  const end = 42 + hdrLen + 16;
  const h = await gcm('decrypt', hdrKey, hdrIv, buf.slice(42, end), authId);

  const reqIv = h.slice(1, 17);
  const reqKey = h.slice(17, 33);
  const respV = h[33];
  const padLen = h[35] >> 4;
  const security = h[35] & 0x0f;
  if (security !== 6) throw new Error('VMess security must be zero');
  if (h[37] !== 1) throw new Error('only TCP');
  const port = (h[38] << 8) | h[39];
  const { addr, next } = readAddr(h, 40, { v4: 1, domain: 2, v6: 3 });
  const bodyEnd = next + padLen;
  const sum = new DataView(h.buffer, h.byteOffset).getUint32(bodyEnd);
  if (fnv1a(h.slice(0, bodyEnd)) !== sum) throw new Error('bad checksum');

  // Response header, encrypted with keys derived from the request key and IV.
  const respKey = (await sha256(reqKey)).slice(0, 16);
  const respIv = (await sha256(reqIv)).slice(0, 16);
  const rLenKey = (await kdf(respKey, 'AEAD Resp Header Len Key')).slice(0, 16);
  const rLenIv = (await kdf(respIv, 'AEAD Resp Header Len IV')).slice(0, 12);
  const rKey = (await kdf(respKey, 'AEAD Resp Header Key')).slice(0, 16);
  const rIv = (await kdf(respIv, 'AEAD Resp Header IV')).slice(0, 12);
  const resp = concat(
    await gcm('encrypt', rLenKey, rLenIv, Uint8Array.of(0, 4)),
    await gcm('encrypt', rKey, rIv, Uint8Array.of(respV, 0, 0, 0)),
  );
  return { addr, port, payload: buf.slice(end), resp };
}

// ---------------------------------------------------------------- WebSocket tunnel
function tunnel(request, parse) {
  const pair = new WebSocketPair();
  const [client, ws] = Object.values(pair);
  ws.accept();

  let remote = null;
  let writer = null;
  let closed = false;
  let chain = Promise.resolve();
  const shut = () => {
    if (closed) return;
    closed = true;
    try { Promise.resolve(remote?.close()).catch(() => {}); } catch { /* already closed */ }
    try { ws.close(1000); } catch { /* already closed */ }
  };

  const onChunk = async (chunk) => {
    if (writer) { await writer.write(chunk); return; }
    const h = await parse(chunk);
    remote = connect({ hostname: h.addr, port: h.port });
    writer = remote.writable.getWriter();
    if (h.payload.length) await writer.write(h.payload);
    let pending = h.resp;
    remote.readable
      .pipeTo(new WritableStream({
        write(data) {
          if (pending) { ws.send(concat(pending, data)); pending = null; } else ws.send(data);
        },
        close: shut,
        abort: shut,
      }))
      .catch(shut);
  };
  const push = (chunk) => { chain = chain.then(() => onChunk(chunk)).catch(shut); };

  const protocol = request.headers.get('sec-websocket-protocol');
  if (protocol) { try { push(fromB64url(protocol)); } catch { /* not early data */ } }
  ws.addEventListener('message', (ev) => {
    push(typeof ev.data === 'string' ? enc.encode(ev.data) : new Uint8Array(ev.data));
  });
  ws.addEventListener('close', shut);
  ws.addEventListener('error', shut);

  const headers = protocol ? { 'Sec-WebSocket-Protocol': protocol } : {};
  return new Response(null, { status: 101, webSocket: client, headers });
}

const ROUTES = [
  ['/vl', (b, id) => parseVless(b, id)],
  ['/vh', (b, id) => parseVless(b, id)],
  ['/vm', (b, id) => parseVmess(b, id)],
  ['/tr', (b, id) => parseTrojan(b, id)],
];

// ---------------------------------------------------------------- Panel
async function newToken(env) {
  const rand = hex(crypto.getRandomValues(new Uint8Array(24)));
  return rand + (await hmacHex(env.ADMIN_KEY, `token:${rand}`)).slice(0, 16);
}
async function isKnownToken(env, token) {
  if (!token || token.length !== 64) return false;
  const rand = token.slice(0, 48);
  return token.slice(48) === (await hmacHex(env.ADMIN_KEY, `token:${rand}`)).slice(0, 16);
}
function tokenFrom(request, url) {
  const h = request.headers.get('x-api-token');
  if (h) return h.trim();
  const auth = request.headers.get('authorization');
  if (auth && auth.toLowerCase().startsWith('bearer ')) return auth.slice(7).trim();
  return (url.searchParams.get('token') || '').trim();
}
const json = (body, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json; charset=utf-8' } });
const html = (body) => new Response(body, { headers: { 'content-type': 'text/html; charset=utf-8' } });

function safeEqual(a, b) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i += 1) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}
function isAdmin(request, url, env) {
  if (!env.ADMIN_KEY) return false;
  const given = request.headers.get('x-admin-key') || url.searchParams.get('key') || '';
  return safeEqual(given, env.ADMIN_KEY);
}

async function builtInServers(host, env) {
  const id = await identity(env);
  const tls = `security=tls&sni=${host}&fp=chrome&type=ws&host=${host}`;
  const vmess = {
    v: '2', ps: 'Cloudflare VMess', add: host, port: '443', id: id.uuid, aid: '0', scy: 'zero',
    net: 'ws', type: 'none', host, path: '/vm', tls: 'tls', sni: host, fp: 'chrome',
  };
  const list = [
    { group: 'vless', name: 'Cloudflare VLESS', link: `vless://${id.uuid}@${host}:443?encryption=none&${tls}&path=%2Fvl#${encodeURIComponent('Cloudflare VLESS')}` },
    { group: 'vless-hu', name: 'Cloudflare VLESS HU', link: `vless://${id.uuid}@${host}:443?encryption=none&${tls}&path=${encodeURIComponent('/vh?ed=2048')}#${encodeURIComponent('Cloudflare VLESS HU')}` },
    { group: 'vmess', name: 'Cloudflare VMess', link: `vmess://${btoa(JSON.stringify(vmess))}` },
    { group: 'trojan', name: 'Cloudflare Trojan', link: `trojan://${id.password}@${host}:443?${tls}&path=%2Ftr#${encodeURIComponent('Cloudflare Trojan')}` },
  ];
  const ips = (env.CLEAN_IPS || '').split(',').map((s) => s.trim()).filter(Boolean).slice(0, 12);
  ips.forEach((ip) => {
    const a = ip.includes(':') ? `[${ip}]` : ip;
    const name = `Cloudflare VLESS | ${ip}`;
    list.push({ group: 'vless', name, link: `vless://${id.uuid}@${a}:443?encryption=none&${tls}&path=%2Fvl#${encodeURIComponent(name)}` });
  });
  return list.map((s, i) => ({ id: `cf${i}`, ...s, order: -100 + i }));
}

async function loadExtra(env) {
  if (!env.DB) return [];
  try { return JSON.parse((await env.DB.get('servers')) || '[]'); } catch { return []; }
}

const page = (title, body) => `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${title}</title>
<style>
  :root{color-scheme:dark}
  *{box-sizing:border-box}
  body{margin:0;min-height:100vh;font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
    background:radial-gradient(1200px 600px at 10% -10%,#12305c 0%,#05070f 55%),#05070f;color:#f2f6ff;
    display:flex;align-items:center;justify-content:center;padding:24px}
  .card{width:100%;max-width:520px;background:rgba(22,29,48,.78);border:1px solid rgba(140,170,230,.18);
    border-radius:22px;padding:28px;box-shadow:0 24px 60px rgba(0,0,0,.5)}
  h1{margin:0 0 6px;font-size:24px;letter-spacing:-.4px}
  p{margin:0 0 18px;color:#a3b1cc;font-size:14px;line-height:1.55}
  button{width:100%;padding:14px;border:0;border-radius:14px;font-size:15px;font-weight:800;color:#04101f;
    background:linear-gradient(135deg,#4da3ff,#a78bfa);cursor:pointer}
  button:active{opacity:.85}
  code{display:block;margin-top:16px;padding:14px;border-radius:12px;background:#0b1020;
    border:1px solid rgba(140,170,230,.18);font-size:13px;word-break:break-all;color:#3dd68c}
  .muted{color:#7e8dab;font-size:12px;margin-top:10px}
  input,select{width:100%;padding:11px 12px;margin-bottom:10px;border-radius:11px;border:1px solid rgba(140,170,230,.22);
    background:#0b1020;color:#f2f6ff;font-size:14px}
  .row{display:flex;gap:8px}
  .row>*{flex:1}
  ul{list-style:none;padding:0;margin:16px 0 0}
  li{display:flex;gap:8px;align-items:center;padding:9px 0;border-top:1px solid rgba(140,170,230,.12);font-size:12.5px}
  li span{flex:1;word-break:break-all;color:#a3b1cc}
  .del{background:#2a1520;color:#ff6b6b;border:1px solid #5a2430;border-radius:9px;padding:6px 10px;
    font-size:11px;font-weight:800;cursor:pointer;width:auto}
</style></head><body><div class="card">${body}</div></body></html>`;

const TOKEN_PAGE = page('KING VPN — token', `<h1>KING <span style="color:#4da3ff">VPN</span></h1>
       <p>Press the button to create a token. The app asks for one automatically, so you only
       need this page if you want a token by hand.</p>
       <button onclick="make()">Create a token</button>
       <div id="out"></div>
       <p class="muted">Tokens are stored on this panel. Keep one private: anyone with it can
       read the server list.</p>
       <script>
         async function make(){
           const r = await fetch('/api/token',{method:'POST',headers:{'Content-Type':'application/json'},
             body:JSON.stringify({label:'web'})});
           const j = await r.json();
           document.getElementById('out').innerHTML =
             '<p>Connection code (paste this in the app):</p><code>'+j.code+'</code><p class="muted">Created '+new Date(j.createdAt).toLocaleString()+'</p>';
         }
       </script>`);
const ADMIN_PAGE = page('KING VPN — admin', `<h1>Servers</h1>
       <p>Add a share link to a group. The first server of a group is the one
       “Fastest country” and that group's button connect to.</p>
       <input id="key" placeholder="Admin key" type="password">
       <select id="group">
         <option value="trojan">Trojan</option>
         <option value="vless">VLESS</option>
         <option value="vmess">VMess</option>
         <option value="vless-hu">VLESS HU</option>
       </select>
       <input id="name" placeholder="Display name (optional)">
       <input id="link" placeholder="vless://… / vmess://… / trojan://… / ss://…">
       <input id="order" placeholder="Order (0 = first)" value="0">
       <button onclick="add()">Add server</button>
       <ul id="list"></ul>
       <script>
         const key = () => document.getElementById('key').value.trim();
         async function load(){
           const r = await fetch('/api/admin/servers',{headers:{'x-admin-key':key()}});
           if(!r.ok){document.getElementById('list').innerHTML='<li>'+((await r.json()).error||'error')+'</li>';return;}
           const j = await r.json();
           document.getElementById('list').innerHTML = j.servers.map(s =>
             '<li><b>'+s.group+'</b><span>'+(s.name? s.name+' — ':'')+s.link+'</span>'+
             '<button class="del" onclick="del(\\''+s.id+'\\')">Delete</button></li>').join('')
             || '<li>No servers yet.</li>';
         }
         async function add(){
           const body={group:document.getElementById('group').value,link:document.getElementById('link').value,
             name:document.getElementById('name').value,order:Number(document.getElementById('order').value||0)};
           const r=await fetch('/api/admin/servers',{method:'POST',
             headers:{'Content-Type':'application/json','x-admin-key':key()},body:JSON.stringify(body)});
           if(!r.ok){alert((await r.json()).error||'error');return;}
           document.getElementById('link').value='';document.getElementById('name').value='';
           load();
         }
         async function del(id){
           await fetch('/api/admin/servers/'+id,{method:'DELETE',headers:{'x-admin-key':key()}});
           load();
         }
         document.getElementById('key').addEventListener('change',load);
       </script>`);

async function panel(request, env, url) {
  const origin = (env.PUBLIC_URL || url.origin).replace(/\/+$/, '');
  const path = url.pathname;
  const method = request.method;

  if (path === '/health') return json({ ok: true });
  if (path === '/' && method === 'GET') return Response.redirect(`${origin}/token`, 302);
  if (path === '/token' && method === 'GET') return html(TOKEN_PAGE);
  if (path === '/admin' && method === 'GET') return html(ADMIN_PAGE);

  if (path === '/api/token' && method === 'POST') {
    if (!env.ADMIN_KEY) return json({ error: 'ADMIN_KEY is not set on the panel.' }, 503);
    const token = await newToken(env);
    return json({ token, code: `kv1.${b64url(origin)}.${token}`, createdAt: Date.now() });
  }
  if (path.startsWith('/api/token/') && method === 'GET') {
    let given = path.slice(11);
    try { given = decodeURIComponent(given); } catch { /* use it as typed */ }
    return json({ valid: await isKnownToken(env, given.trim()) });
  }
  if (path === '/api/servers' && method === 'GET') {
    if (!(await isKnownToken(env, tokenFrom(request, url)))) return json({ error: 'A valid token is required.' }, 401);
    const extra = (await loadExtra(env)).map((s) => ({ ...s, order: s.order ?? 0 }));
    const all = [...(await builtInServers(url.host, env)), ...extra]
      .sort((a, b) => (a.order ?? 0) - (b.order ?? 0) || (b.createdAt || 0) - (a.createdAt || 0));
    return json({ servers: all.map((s) => ({ id: s.id, group: s.group, link: s.link, name: s.name })) });
  }

  if (path.startsWith('/api/admin/')) {
    if (!env.ADMIN_KEY) return json({ error: 'ADMIN_KEY is not set on the panel.' }, 503);
    if (!isAdmin(request, url, env)) return json({ error: 'Wrong admin key.' }, 401);
    if (!env.DB) return json({ error: 'Bind a KV namespace named DB to store servers.' }, 503);
    let list = await loadExtra(env);
    if (path === '/api/admin/servers' && method === 'GET') return json({ servers: list });
    if (path === '/api/admin/servers' && method === 'POST') {
      const body = await request.json().catch(() => ({}));
      const group = String(body.group || '').trim();
      const link = String(body.link || '').trim();
      const order = Number(body.order ?? 0);
      if (!GROUPS.includes(group)) return json({ error: `group must be one of: ${GROUPS.join(', ')}` }, 400);
      if (!/^(vless|vmess|trojan|ss):\/\//i.test(link)) return json({ error: 'link must start with vless://, vmess://, trojan:// or ss://' }, 400);
      const server = {
        id: hex(crypto.getRandomValues(new Uint8Array(8))), group, link,
        name: String(body.name || '').trim() || undefined,
        order: Number.isFinite(order) ? order : 0, createdAt: Date.now(),
      };
      list.push(server);
      await env.DB.put('servers', JSON.stringify(list));
      return json({ server });
    }
    if (path.startsWith('/api/admin/servers/') && method === 'DELETE') {
      const sid = path.slice('/api/admin/servers/'.length);
      const next = list.filter((s) => s.id !== sid);
      if (next.length === list.length) return json({ error: 'No such server.' }, 404);
      await env.DB.put('servers', JSON.stringify(next));
      return json({ ok: true });
    }
  }
  return json({ error: 'Not found.' }, 404);
}

export default {
  // Nothing below may throw out of fetch(): an uncaught exception is Cloudflare's error 1101.
  async fetch(request, env) {
    try {
      const url = new URL(request.url);
      if ((request.headers.get('upgrade') || '').toLowerCase() === 'websocket') {
        const route = ROUTES.find(([p]) => url.pathname === p || url.pathname.startsWith(`${p}/`));
        if (!route || !env.ADMIN_KEY) return new Response('Not found', { status: 404 });
        const id = await identity(env);
        return tunnel(request, (buf) => route[1](buf, id));
      }
      return await panel(request, env, url);
    } catch {
      return json({ error: 'Something went wrong. Try again.' }, 500);
    }
  },
};
