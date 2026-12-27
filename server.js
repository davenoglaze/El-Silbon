// El Silbón: one small server for the website, sign-ups, the leaderboard, matchmaking and live rooms.
// Start with: npm install && npm start. Everything it remembers is in one file, data/db.json.
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import crypto from 'node:crypto';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { WebSocketServer } from 'ws';

const HERE = path.dirname(fileURLToPath(import.meta.url)), PUB = path.join(HERE, 'public'), DATA = process.env.RAILWAY_VOLUME_MOUNT_PATH || process.env.DATA_DIR || path.join(HERE, 'data'), PORT = +process.env.PORT || 8080;
const RAIL = !!process.env.RAILWAY_ENVIRONMENT_ID, RENDER = !!process.env.RENDER, PROXY = RAIL || RENDER || process.env.TRUST_PROXY === '1'; // set to 1 when a host or nginx in front adds X-Forwarded-For
const scrypt = promisify(crypto.scrypt), DAY = 864e5, CHARS = ['mateo', 'rosa', 'abuelo', 'ines'];

// ---------- storage ----------
fs.mkdirSync(DATA, { recursive: true });
const FILE = path.join(DATA, 'db.json');
let db = { users: {}, players: {}, sessions: {} };
if (fs.existsSync(FILE)) db = { ...db, ...JSON.parse(fs.readFileSync(FILE, 'utf8')) };
const maps = (o) => Object.assign(Object.create(null), o); for (const k of ['users', 'players', 'sessions']) db[k] = maps(db[k]);
let dirty = false, writing = false;
const touch = () => { dirty = true; };
function flush() { if (!dirty) return; dirty = false; const t = FILE + '.tmp'; fs.writeFileSync(t, JSON.stringify(db), { mode: 0o600 }); fs.renameSync(t, FILE); }
setInterval(async () => { if (!dirty || writing) return; writing = true; dirty = false; try { const t = FILE + '.tmp'; await fs.promises.writeFile(t, JSON.stringify(db), { mode: 0o600 }); await fs.promises.rename(t, FILE); } catch (e) { dirty = true; console.error('Could not save:', e.message); } writing = false; }, 2000).unref();
for (const s of ['SIGINT', 'SIGTERM']) process.on(s, () => { dirty = true; flush(); process.exit(0); });

// ---------- helpers ----------
const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');
const clean = (s) => (typeof s === 'string' ? s : '').normalize('NFC').replace(/[^\p{L}\p{N} _.-]/gu, '').replace(/\s+/g, ' ').trim().slice(0, 16);
const keyOf = (n) => n.toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/[^a-z0-9]/g, '-');
const int = (v, max) => (Number.isFinite(v) ? Math.max(0, Math.min(max, Math.floor(v))) : 0);
const hits = new Map(); // simple rate limits, per address and purpose
function tooMany(key, max, ms) { const n = Date.now(), h = hits.get(key); if (!h || h.until < n) { hits.set(key, { n: 1, until: n + ms }); return false; } return ++h.n > max; }
setInterval(() => { const n = Date.now(); for (const [k, h] of hits) if (h.until < n) hits.delete(k); for (const [k, s] of Object.entries(db.sessions)) if (s.until < n) { delete db.sessions[k]; touch(); } }, 6e4).unref();
const ipOf = (q) => (RAIL && String(q.headers['x-real-ip'] || '').trim()) || (RENDER && String(q.headers['x-forwarded-for'] || '').split(',')[0].trim()) || (PROXY && String(q.headers['x-forwarded-for'] || '').split(',').pop().trim()) || q.socket.remoteAddress || '?';
const httpsOf = (q) => q.socket.encrypted || (PROXY && q.headers['x-forwarded-proto'] === 'https');
const cookieOf = (q) => (/(?:^|;\s*)sid=([a-f0-9]{64})/.exec(q.headers.cookie || '') || [])[1];
const userOf = (q) => { const c = cookieOf(q), s = c && db.sessions[sha(c)]; return s && s.until > Date.now() ? s.u : null; };
// Only pages from this same site may change anything or open a live connection.
const sameSite = (q) => { const o = q.headers.origin; if (!o) return false; try { return new URL(o).host === ((PROXY && q.headers['x-forwarded-host']) || q.headers.host); } catch { return false; } };
const HEAD = { 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'same-origin', 'X-Frame-Options': 'DENY', 'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval' https://cdn.jsdelivr.net; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data: blob:; connect-src 'self' ws: wss:; worker-src 'self' blob:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'" };
const json = (r, code, o, h) => { r.writeHead(code, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...HEAD, ...h }); r.end(JSON.stringify(o)); };
const body = (q, max = 8192) => new Promise((ok, no) => { let s = '', n = 0; q.on('data', (c) => { n += c.length; if (n > max) { no(new Error('big')); q.destroy(); } else s += c; }); q.on('end', () => { try { const o = JSON.parse(s || '{}'); ok(o && typeof o === 'object' ? o : {}); } catch { ok({}); } }); q.on('error', no); });

// ---------- accounts ----------
async function hash(pw) { const salt = crypto.randomBytes(16); return salt.toString('hex') + ':' + (await scrypt(pw, salt, 64)).toString('hex'); }
async function check(pw, h) { const [s, k] = h.split(':'); return crypto.timingSafeEqual(Buffer.from(k, 'hex'), await scrypt(pw, Buffer.from(s, 'hex'), 64)); }
const DUMMY = await hash('nobody');
function logIn(q, r, u) { const t = crypto.randomBytes(32).toString('hex'); db.sessions[sha(t)] = { u, until: Date.now() + 60 * DAY }; touch(); json(r, 200, { user: { id: u, name: db.users[u].name } }, { 'Set-Cookie': `sid=${t}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${60 * 86400}${httpsOf(q) ? '; Secure' : ''}` }); }
const byKey = maps(); for (const [id, u] of Object.entries(db.users)) byKey[u.key] = id;
const LIM = { p: 0 };
async function api(q, r, url) {
  const ip = ipOf(q), p = url.pathname.slice(5), me = userOf(q);
  if (q.method === 'GET') {
    if (p === 'me') return json(r, 200, { user: me ? { id: me, name: db.users[me].name } : null });
    if (p === 'board') return json(r, 200, { docs: Object.entries(db.players).sort((a, b) => b[1].xp - a[1].xp).slice(0, 20).map(([id, d]) => ({ id, d: pub(d) })) });
    if (tooMany('get' + ip, 240, 6e4)) return json(r, 429, { error: 'Slow down for a moment.' });
    if (p === 'added') return json(r, 200, { docs: me ? Object.entries(db.players).filter(([, d]) => d.out.includes(me)).slice(0, 200).map(([id, d]) => ({ id, d: pub(d, me) })) : [] });
    if (p.startsWith('player/')) { const id = p.slice(7), d = db.players[id]; return json(r, 200, { d: d ? (id === me ? d : pub(d, me)) : null }); }
    if (p.startsWith('name/')) return json(r, 200, { o: byKey[p.slice(5)] || null });
    return json(r, 404, {});
  }
  if (q.method !== 'POST' || !sameSite(q)) return json(r, 403, { error: 'Not allowed.' });
  const b = await body(q);
  if (p === 'register' || p === 'login') {
    if (LIM.p > 12) return json(r, 503, { error: 'Lots of people are signing in. Try again in a few seconds.' });
    LIM.p++;
    try {
      const name = clean(b.name), key = keyOf(name), pw = typeof b.password === 'string' ? b.password.slice(0, 200) : '';
      if (p === 'register') {
        if (name.length < 3 || !/[a-z0-9]/.test(key)) return json(r, 400, { error: 'Use a name with at least 3 letters or numbers.' });
        if (pw.length < 8) return json(r, 400, { error: 'Use at least 8 characters for the password.' });
        if (byKey[key]) return json(r, 409, { error: 'That name is taken. Try another.' });
        if (tooMany('reg' + ip, 10, 36e5)) return json(r, 429, { error: 'Too many new accounts from here. Try again in an hour.' });
        const h = await hash(pw); if (byKey[key]) return json(r, 409, { error: 'That name is taken. Try another.' });
        const id = 'u' + crypto.randomBytes(9).toString('hex'); db.users[id] = { name, key, h, at: Date.now() }; byKey[key] = id; db.players[id] = { n: name, c: 'mateo', xp: 0, nights: 0, wins: 0, bones: 0, rev: 0, out: [], at: 0 }; return logIn(q, r, id);
      }
      if (tooMany('log' + ip, 30, 9e5) || tooMany('log:' + key + ip, 10, 9e5) || tooMany('log:' + key, 200, 9e5)) return json(r, 429, { error: 'Too many tries. Wait fifteen minutes.' });
      const id = byKey[key], ok = await check(pw, id ? db.users[id].h : DUMMY); if (!id || !ok) return json(r, 401, { error: 'That name and password don’t match.' }); hits.delete('log:' + key + ip); return logIn(q, r, id);
    } finally { LIM.p--; }
  }
  if (!me) return json(r, 401, { error: 'Log in first.' });
  if (p === 'logout') { delete db.sessions[sha(cookieOf(q))]; touch(); return json(r, 200, {}, { 'Set-Cookie': 'sid=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0' }); }
  if (p === 'player') { if (tooMany('sav' + me, 40, 6e4)) return json(r, 429, {}); save(me, b); return json(r, 200, { n: db.users[me].name }); }
  json(r, 404, {});
}
const pub = (d, me) => ({ n: d.n, c: d.c, xp: d.xp, nights: d.nights, wins: d.wins, bones: d.bones, rev: d.rev, out: me && d.out.includes(me) ? [me] : [] });
// Players run the game themselves, so a cheater could report a false score. This caps how fast a score can grow.
function save(id, b) {
  const o = db.players[id], n = Date.now(); if (CHARS.includes(b.c)) o.c = b.c; if (Array.isArray(b.out)) o.out = [...new Set(b.out.filter((x) => typeof x === 'string' && /^u[a-f0-9]{18}$/.test(x) && x !== id))].slice(0, 60);
  if (int(b.nights, 1e6) === o.nights + 1 && n - o.at > 9e4) { o.at = n; o.nights++; o.xp += Math.min(1500, Math.max(0, int(b.xp, 1e7) - o.xp)); o.wins += int(b.wins, 1e6) > o.wins ? 1 : 0; o.bones += Math.min(7, Math.max(0, int(b.bones, 1e6) - o.bones)); o.rev += Math.min(20, Math.max(0, int(b.rev, 1e6) - o.rev)); }
  touch();
}

// ---------- website files ----------
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.json': 'application/json', '.webp': 'image/webp', '.png': 'image/png', '.mp3': 'audio/mpeg' };
const files = maps(), add = (u, b) => { const x = path.extname(u); if (TYPES[x]) files[u] = { b, z: /html|css|js/.test(x) ? zlib.gzipSync(b) : null, t: TYPES[x], tag: '"' + sha(b).slice(0, 20) + '"' }; };
// The website is either a public/ folder or the same files packed into site.bin (fewer files to upload).
if (fs.existsSync(PUB)) (function walk(d, u) { for (const e of fs.readdirSync(d, { withFileTypes: true })) { const f = path.join(d, e.name); if (e.isDirectory()) walk(f, u + e.name + '/'); else add(u + e.name, fs.readFileSync(f)); } })(PUB, '/');
else { const b = zlib.gunzipSync(fs.readFileSync(path.join(HERE, 'site.bin'))), n = b.readUInt32LE(0); for (const [u, at, len] of JSON.parse(b.toString('utf8', 4, 4 + n))) add(u, b.subarray(4 + n + at, 4 + n + at + len)); }
function serve(q, r, url) {
  const f = files[url.pathname === '/' ? '/index.html' : url.pathname]; if (!f) { r.writeHead(404, { 'Content-Type': 'text/plain', ...HEAD }); return r.end('Not found'); }
  const h = { 'Content-Type': f.t, ETag: f.tag, 'Cache-Control': 'no-cache', Vary: 'Accept-Encoding', ...HEAD }; if (q.headers['if-none-match'] === f.tag) { r.writeHead(304, h); return r.end(); }
  const z = f.z && /\bgzip\b/.test(q.headers['accept-encoding'] || ''), b = z ? f.z : f.b; if (z) h['Content-Encoding'] = 'gzip'; h['Content-Length'] = b.length; r.writeHead(200, h); r.end(q.method === 'HEAD' ? undefined : b);
}
const srv = http.createServer((q, r) => { let url; try { url = new URL(q.url, 'http://x'); } catch { r.writeHead(400); return r.end(); } if (url.pathname.startsWith('/api/')) return api(q, r, url).catch((e) => { if (e.message !== 'big') console.error(e); if (!r.headersSent) json(r, 500, { error: 'Something went wrong. Try again.' }); }); if (q.method !== 'GET' && q.method !== 'HEAD') { r.writeHead(405); return r.end(); } serve(q, r, url); });

// ---------- live rooms: everyone in a room sees what the others last shared ----------
const rooms = new Map(), LOBBY = 'lobby', ROOM = /^[a-z0-9][a-z0-9_.-]{0,40}$/; let nid = 0;
const wss = new WebSocketServer({ noServer: true, maxPayload: 8192 }), perIp = new Map();
srv.on('upgrade', (q, s, head) => { s.on('error', () => {}); const u = userOf(q), ip = ipOf(q); if (q.url !== '/live' || !u || !sameSite(q) || (perIp.get(ip) || 0) >= 24) { s.write('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n'); return s.destroy(); } wss.handleUpgrade(q, s, head, (w) => join(w, u, ip)); });
const say = (w, o) => { if (w.readyState === 1 && w.bufferedAmount < 262144) w.send(typeof o === 'string' ? o : JSON.stringify(o)); };
function enter(w, name) {
  let m = rooms.get(name); if (!m) rooms.set(name, m = new Map()); if (m.has(w)) return; if (name !== LOBBY && m.size >= 12) return say(w, { t: 'no', r: name }); const p = { peer: w.pid, by: w.uid, d: {} };
  say(w, { t: 'in', r: name, me: w.pid, l: [...m.values()] }); m.set(w, p); w.in.add(name); const s = JSON.stringify({ t: 'p', r: name, p }); for (const o of m.keys()) if (o !== w) say(o, s);
}
function leave(w, name) { const m = rooms.get(name); if (!m?.delete(w)) return; w.in.delete(name); const s = JSON.stringify({ t: 'x', r: name, peer: w.pid }); for (const o of m.keys()) say(o, s); if (!m.size) rooms.delete(name); }
function join(w, uid, ip) {
  w.uid = uid; w.pid = (++nid).toString(36) + crypto.randomBytes(4).toString('hex'); w.in = new Set(); w.alive = true; w.budget = 90; perIp.set(ip, (perIp.get(ip) || 0) + 1);
  w.on('pong', () => { w.alive = true; }); w.on('error', () => {}); w.on('close', () => { for (const r of [...w.in]) leave(w, r); const n = perIp.get(ip) - 1; if (n > 0) perIp.set(ip, n); else perIp.delete(ip); });
  w.on('message', (raw) => {
    if (--w.budget < 0) { if (w.budget < -600) w.terminate(); return; } let m; try { m = JSON.parse(raw); } catch { return; } if (!m || typeof m !== 'object' || typeof m.r !== 'string' || !ROOM.test(m.r)) return;
    if (m.t === 'join') { if (w.in.size < 6) enter(w, m.r); } else if (m.t === 'leave') { if (m.r !== LOBBY) leave(w, m.r); }
    else if (m.t === 'p' && m.d && typeof m.d === 'object' && !Array.isArray(m.d)) { const g = rooms.get(m.r), me = g?.get(w); if (!me || JSON.stringify(m.d).length > 4096) return; me.d = m.d; const s = JSON.stringify({ t: 'p', r: m.r, p: me }); for (const o of g.keys()) if (o !== w) say(o, s); }
  });
  enter(w, LOBBY);
}
setInterval(() => { for (const w of wss.clients) w.budget = Math.min(90, w.budget + 45); }, 1000).unref();
setInterval(() => { for (const w of wss.clients) { if (!w.alive) { w.terminate(); continue; } w.alive = false; w.ping(); } }, 15000).unref();

srv.listen(PORT, () => console.log(`El Silbón is open on http://localhost:${PORT}`));
