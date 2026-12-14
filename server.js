'use strict';
const express = require('express'), Database = require('better-sqlite3'), multer = require('multer');
const crypto = require('crypto'), path = require('path'), fs = require('fs');

const DATA = process.env.DATA_DIR || path.join(__dirname, 'data'), UP = path.join(DATA, 'uploads');
fs.mkdirSync(UP, { recursive: true });
const db = new Database(path.join(DATA, 'app.db'));
db.pragma('journal_mode = WAL');
db.exec(`CREATE TABLE IF NOT EXISTS accounts(uid TEXT PRIMARY KEY, phone TEXT UNIQUE, salt TEXT, hash TEXT, admin INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS docs(col TEXT, id TEXT, data TEXT, PRIMARY KEY(col, id));
CREATE TABLE IF NOT EXISTS files(path TEXT PRIMARY KEY, name TEXT);`);

const SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');
const BOOT = Date.now().toString(36);
const now = () => Math.floor(Date.now() / 1000);
const rid = () => crypto.randomUUID().replace(/-/g, '').slice(0, 20);
const hp = (p, s) => crypto.scryptSync(String(p), s, 32, { N: 8192 }).toString('hex');
const safe = (a, b) => a.length === b.length && crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));
const dget = (c, i) => { const r = db.prepare('SELECT data FROM docs WHERE col=? AND id=?').get(c, i); return r ? JSON.parse(r.data) : null; };
const dset = (c, i, d) => db.prepare('INSERT INTO docs(col,id,data) VALUES(?,?,?) ON CONFLICT(col,id) DO UPDATE SET data=excluded.data').run(c, i, JSON.stringify(d));
const V = {}; const bump = c => { V[c] = (V[c] || 0) + 1; };
const mg = (a, b) => { for (const k in b) { const v = b[k]; a[k] = v && typeof v === 'object' && !Array.isArray(v) && !v.seconds && a[k] && typeof a[k] === 'object' ? mg(a[k], v) : v; } return a; };
const changed = (a, b) => [...new Set([...Object.keys(a), ...Object.keys(b)])].filter(k => JSON.stringify(a[k]) !== JSON.stringify(b[k]));

function newCode(uid) { for (;;) { const c = String(1000 + crypto.randomInt(9000)); if (!dget('codes', c)) { dset('codes', c, { uid }); return c; } } }
function mkAcc(phone, pw, name, admin) {
  if (db.prepare('SELECT 1 FROM accounts WHERE phone=?').get(phone)) return null;
  const uid = rid(), salt = crypto.randomBytes(8).toString('hex');
  db.prepare('INSERT INTO accounts VALUES(?,?,?,?,?)').run(uid, phone, salt, hp(pw, salt), admin ? 1 : 0);
  dset('users', uid, { name, phone, code: newCode(uid), banned: false, createdAt: { seconds: now() } });
  return uid;
}

/* ---- الحسابات الجاهزة ---- */
const AP = process.env.ADMIN_PHONE || '01111111111', APW = process.env.ADMIN_PASSWORD;
if (APW) {
  try {
    const a = db.prepare('SELECT uid FROM accounts WHERE admin=1').get();
    if (!a) { mkAcc(AP, APW, process.env.ADMIN_NAME || 'يوسف محمد', 1); console.log('تم إنشاء حساب الأدمن', AP); }
    else {
      const salt = crypto.randomBytes(8).toString('hex');
      db.prepare('UPDATE accounts SET phone=?, salt=?, hash=? WHERE uid=?').run(AP, salt, hp(APW, salt), a.uid);
      const u = dget('users', a.uid); if (u) { u.phone = AP; dset('users', a.uid, u); }
      console.log('تم تحديث بيانات الأدمن من متغيرات Railway');
    }
  } catch (e) { console.error('تعذّر ضبط حساب الأدمن:', e.message); }
} else console.warn('تحذير: ADMIN_PASSWORD غير مضبوط، مفيش حساب أدمن.');
const N = +(process.env.SEED_STUDENTS ?? 0); let made = 0;
for (let n = 1; n <= N; n++) if (mkAcc('0' + (1111111111 + n), 'STUDENT' + n, 'طالب ' + n, 0)) made++;
if (made) console.log('تم إنشاء ' + made + ' حساب طالب');

/* ---- الجلسات ---- */
const sign = s => crypto.createHmac('sha256', SECRET).update(s).digest('hex');
const setSess = (req, res, uid) => { const exp = Date.now() + 30 * 864e5, p = uid + '.' + exp;
  res.setHeader('Set-Cookie', `s=${p}.${sign(p)}; HttpOnly; Path=/; Max-Age=${30 * 86400}; SameSite=Lax${req.secure ? '; Secure' : ''}`); };
const getUser = req => { const m = /(?:^|; )s=([^;]+)/.exec(req.headers.cookie || ''); if (!m) return null;
  const [uid, exp, sig] = m[1].split('.'); if (!sig || !safe(sign(uid + '.' + exp), sig) || +exp < Date.now()) return null;
  const a = db.prepare('SELECT uid,phone,admin FROM accounts WHERE uid=?').get(uid); return a ? { uid: a.uid, phone: a.phone, admin: !!a.admin } : null; };
const err = (res, s, code) => res.status(s).json({ code });
const tries = new Map();
const limited = ip => { const t = Date.now(), a = (tries.get(ip) || []).filter(x => t - x < 3e5); tries.set(ip, a); return a.length >= 15; };

/* ---- الصلاحيات (نفس قواعد Firebase) ---- */
const isOk = u => { if (!u) return false; if (u.admin) return true; const d = dget('users', u.uid); return !!d && d.banned !== true; };
const chatOpen = () => { const s = dget('settings', 'site'); return !s || s.chatOpen !== false; };
const READ_OK = ['subjects', 'items', 'live', 'schedule', 'chat', 'summaries'];
const canRead = (c, id, u) => c === 'settings' ? true : c === 'users' ? !!u && (u.admin || (!!id && id === u.uid)) : c === 'codes' ? !!u && u.admin : READ_OK.includes(c) && isOk(u);
function canWrite(op, c, id, u, nd, old) {
  if (!u) return false;
  if (['settings', 'subjects', 'items', 'live', 'schedule'].includes(c)) return u.admin;
  if (c === 'users') { if (u.admin) return true; return id === u.uid && op === 'update' && !!old && changed(old, nd).every(k => k === 'photo' || k === 'name'); }
  if (c === 'chat') {
    if (op === 'delete') return u.admin || (isOk(u) && !!old && old.uid === u.uid);
    if (!isOk(u)) return false;
    if (op === 'create') return chatOpen() && !(dget('users', u.uid) || {}).muted && nd.uid === u.uid && Object.keys(nd).every(k => ['uid', 'name', 'text', 'type', 'ref', 'ts'].includes(k));
    return !!old && old.uid === u.uid && changed(old, nd).every(k => k === 'text' || k === 'edited');
  }
  if (c === 'summaries') {
    if (op === 'delete') return u.admin || (isOk(u) && !!old && old.uid === u.uid);
    return op === 'create' && isOk(u) && chatOpen() && !(dget('users', u.uid) || {}).muted && nd.uid === u.uid && String(nd.img || '').length < 950000;
  }
  return false;
}

const app = express();
app.set('trust proxy', 1); app.disable('x-powered-by');
app.use((q, s, n) => { s.setHeader('X-Content-Type-Options', 'nosniff'); s.setHeader('Referrer-Policy', 'same-origin'); n(); });
app.use(express.json({ limit: '3mb' }));
app.get('/health', (q, s) => s.send('ok'));

/* ---- تسجيل الدخول ---- */
app.post('/api/login', (req, res) => {
  if (limited(req.ip)) return err(res, 429, 'auth/too-many-requests');
  const { phone, password } = req.body || {};
  const a = db.prepare('SELECT * FROM accounts WHERE phone=?').get(String(phone || ''));
  if (!a || !safe(hp(password || '', a.salt), a.hash)) { tries.get(req.ip).push(Date.now()); return err(res, 401, 'auth/invalid-credential'); }
  setSess(req, res, a.uid);
  const lu = dget('users', a.uid); if (lu) { lu.lastLogin = now(); dset('users', a.uid, lu); bump('users'); }
  res.json({ uid: a.uid, phone: a.phone });
});
app.post('/api/register', (req, res) => {
  if (process.env.ALLOW_SIGNUP === '0') return err(res, 403, 'signup-closed');
  const { phone, password, name } = req.body || {};
  if (!/^\d{8,15}$/.test(String(phone || '')) || String(password || '').length < 6) return err(res, 400, 'bad-input');
  const uid = mkAcc(String(phone), String(password), String(name || '').trim().slice(0, 40) || 'طالب ' + String(phone).slice(-4), 0);
  if (!uid) return err(res, 409, 'auth/email-already-in-use');
  setSess(req, res, uid); res.json({ uid, phone });
});
app.post('/api/logout', (q, s) => { s.setHeader('Set-Cookie', 's=; Path=/; Max-Age=0'); s.json({ ok: 1 }); });
app.get('/api/me', (q, s) => s.json(getUser(q) || {}));
app.post('/api/password', (req, res) => {
  const u = getUser(req); if (!u) return err(res, 401, 'permission-denied');
  const { old, password } = req.body || {}, a = db.prepare('SELECT * FROM accounts WHERE uid=?').get(u.uid);
  if (!safe(hp(old || '', a.salt), a.hash)) return err(res, 401, 'auth/invalid-credential');
  if (String(password || '').length < 6) return err(res, 400, 'weak-password');
  const salt = crypto.randomBytes(8).toString('hex');
  db.prepare('UPDATE accounts SET salt=?, hash=? WHERE uid=?').run(salt, hp(password, salt), u.uid); res.json({ ok: 1 });
});

/* ---- البيانات (مثل Firestore) ---- */
const cond = (req, res, c, u) => {
  const e = `"${BOOT}-${V[c] || 0}-${u ? u.uid : 'x'}"`;
  res.setHeader('ETag', e); res.setHeader('Cache-Control', 'no-cache'); res.setHeader('Vary', 'Cookie');
  if (req.headers['if-none-match'] === e) { res.status(304).end(); return true; } return false;
};
app.get('/api/d/:c/:i', (req, res) => {
  const u = getUser(req), { c, i } = req.params;
  if (c === 'admins') return res.json({ exists: !!(u && u.admin && u.uid === i) });
  if (!canRead(c, i, u)) return err(res, u ? 403 : 401, 'permission-denied');
  if (cond(req, res, c, u)) return;
  const d = dget(c, i); res.json({ exists: !!d, data: d });
});
app.get('/api/c/:c', (req, res) => {
  const u = getUser(req), c = req.params.c;
  if (!canRead(c, null, u)) return err(res, u ? 403 : 401, 'permission-denied');
  if (cond(req, res, c, u)) return;
  const o = /^\w+$/.test(req.query.o || '') ? req.query.o : null, dir = req.query.d === 'desc' ? 'DESC' : 'ASC', l = Math.min(+req.query.l || 1000, 1000);
  const rows = db.prepare(`SELECT id,data FROM docs WHERE col=?${o ? ` ORDER BY json_extract(data,'$.${o}') ${dir}` : ''} LIMIT ?`).all(c, l);
  res.json({ docs: rows.map(r => ({ id: r.id, data: JSON.parse(r.data) })) });
});
function write(req, res, kind) {
  const u = getUser(req), c = req.params.c; if (!u) return err(res, 401, 'permission-denied');
  const id = req.params.i || rid(), old = dget(c, id);
  const body = req.body && typeof req.body === 'object' && !Array.isArray(req.body) ? req.body : {};
  if (kind === 'delete') {
    if (!old || !canWrite('delete', c, id, u, null, old)) return err(res, 403, 'permission-denied');
    db.prepare('DELETE FROM docs WHERE col=? AND id=?').run(c, id); bump(c); return res.json({ ok: 1 });
  }
  let nd;
  if (kind === 'patch') { if (!old) return err(res, 404, 'not-found'); nd = { ...old, ...body }; }
  else if (kind === 'merge') nd = mg(old ? JSON.parse(JSON.stringify(old)) : {}, body);
  else nd = body;
  if (!canWrite(old ? 'update' : 'create', c, id, u, nd, old)) return err(res, 403, 'permission-denied');
  if (c === 'users' && !u.admin) {
    if (nd.photo !== undefined && !(typeof nd.photo === 'string' && /^data:image\//.test(nd.photo) && nd.photo.length < 300000)) return err(res, 400, 'bad-photo');
    if (typeof nd.name !== 'string' || !nd.name.trim() || nd.name.length > 40) return err(res, 400, 'bad-name');
  }
  dset(c, id, nd); bump(c); res.json({ id });
}
app.put('/api/d/:c/:i', (q, s) => write(q, s, q.query.merge ? 'merge' : 'set'));
app.patch('/api/d/:c/:i', (q, s) => write(q, s, 'patch'));
app.post('/api/c/:c', (q, s) => write(q, s, 'set'));
app.delete('/api/d/:c/:i', (q, s) => write(q, s, 'delete'));

/* ---- رفع الملفات ---- */
const upl = multer({ dest: path.join(DATA, 'tmp'), limits: { fileSize: (+process.env.MAX_UPLOAD_MB || 200) * 1048576 } });
const adminOnly = (q, s, n) => { const u = getUser(q); if (!u || !u.admin) return err(s, 403, 'permission-denied'); n(); };
app.post('/api/upload', adminOnly, upl.single('file'), (req, res) => {
  const f = req.file; if (!f) return err(res, 400, 'no-file');
  const p = String(req.body.path || ''), pub = p.startsWith('files/public/');
  const name = (pub ? 'pub-' : '') + crypto.randomBytes(12).toString('hex') + path.extname(f.originalname).toLowerCase().replace(/[^.\w]/g, '');
  fs.renameSync(f.path, path.join(UP, name));
  db.prepare('INSERT OR REPLACE INTO files VALUES(?,?)').run(p, name); res.json({ url: '/files/' + name, name });
});
app.delete('/api/upload', adminOnly, (req, res) => {
  const r = db.prepare('SELECT name FROM files WHERE path=?').get(String(req.query.path || ''));
  if (r) { try { fs.unlinkSync(path.join(UP, r.name)); } catch (e) {} db.prepare('DELETE FROM files WHERE path=?').run(req.query.path); }
  res.json({ ok: 1 });
});
app.get('/files/:name', (req, res) => {
  const n = path.basename(req.params.name);
  if (!n.startsWith('pub-') && !isOk(getUser(req))) return res.sendStatus(401);
  res.sendFile(path.join(UP, n), e => { if (e && !res.headersSent) res.sendStatus(404); });
});

/* ---- التحكم في الحسابات (للأدمن فقط) ---- */
app.patch('/api/admin/user/:uid', adminOnly, (req, res) => {
  const { uid } = req.params, a = db.prepare('SELECT * FROM accounts WHERE uid=?').get(uid);
  if (!a) return err(res, 404, 'not-found');
  const b = req.body || {}, u = dget('users', uid) || {};
  try {
    if (b.phone !== undefined) {
      const p = String(b.phone); if (!/^\d{8,15}$/.test(p)) return err(res, 400, 'bad-phone');
      db.prepare('UPDATE accounts SET phone=? WHERE uid=?').run(p, uid); u.phone = p;
    }
    if (b.name !== undefined) { const n = String(b.name).trim().slice(0, 40); if (!n) return err(res, 400, 'bad-name'); u.name = n; }
    if (b.password !== undefined) {
      if (String(b.password).length < 6) return err(res, 400, 'weak-password');
      const salt = crypto.randomBytes(8).toString('hex');
      db.prepare('UPDATE accounts SET salt=?, hash=? WHERE uid=?').run(salt, hp(b.password, salt), uid);
    }
  } catch (e) { return err(res, 409, 'phone-taken'); }
  dset('users', uid, u); bump('users'); res.json({ ok: 1 });
});
app.delete('/api/admin/user/:uid', adminOnly, (req, res) => {
  const { uid } = req.params, a = db.prepare('SELECT admin FROM accounts WHERE uid=?').get(uid);
  if (!a) return err(res, 404, 'not-found');
  if (a.admin) return err(res, 400, 'cannot-delete-admin');
  db.prepare('DELETE FROM accounts WHERE uid=?').run(uid);
  for (const c of ['users', 'codes', 'chat', 'summaries']) {
    for (const r of db.prepare('SELECT id,data FROM docs WHERE col=?').all(c)) {
      const d = JSON.parse(r.data);
      if (c === 'users' ? r.id === uid : d.uid === uid) db.prepare('DELETE FROM docs WHERE col=? AND id=?').run(c, r.id);
    }
    bump(c);
  }
  res.json({ ok: 1 });
});

app.use(express.static(path.join(__dirname, 'public')));
app.listen(process.env.PORT || 3000, '0.0.0.0', () => console.log('السيرفر شغال'));
