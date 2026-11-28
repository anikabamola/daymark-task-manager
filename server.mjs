import { createServer } from 'node:http';
import { createReadStream, existsSync, mkdirSync } from 'node:fs';
import { extname, join, resolve, sep } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  createHash, randomBytes, randomUUID, scrypt as scryptCallback, timingSafeEqual,
} from 'node:crypto';
import { promisify } from 'node:util';

const scrypt = promisify(scryptCallback);
const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || '127.0.0.1';
const IS_PROD = process.env.NODE_ENV === 'production';
const TRUST_PROXY = process.env.TRUST_PROXY === '1';
const SESSION_MS = 7 * 24 * 60 * 60 * 1000;
const DB_DIR = resolve(process.env.DATA_DIR || './data');
mkdirSync(DB_DIR, { recursive: true });
const db = new DatabaseSync(join(DB_DIR, 'daymark.sqlite'), { timeout: 5000 });
db.exec(`
  PRAGMA journal_mode = WAL;
  PRAGMA foreign_keys = ON;
  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL, created_at TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL, created_at INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions(expires_at);
  CREATE TABLE IF NOT EXISTS tasks (
    id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    title TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', project TEXT NOT NULL,
    status TEXT NOT NULL, priority TEXT NOT NULL, due TEXT NOT NULL DEFAULT '',
    progress INTEGER NOT NULL DEFAULT 0, checks INTEGER NOT NULL DEFAULT 0,
    total INTEGER NOT NULL DEFAULT 0, owners TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL, updated_at TEXT NOT NULL
  );
  CREATE INDEX IF NOT EXISTS tasks_user ON tasks(user_id, created_at DESC);
`);

const mime = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.ico': 'image/x-icon' };
const publicDir = resolve('./');
const sessions = new Map();
const authAttempts = new Map();
const sessionCookie = IS_PROD ? '__Host-daymark_session' : 'daymark_session';
const hashToken = token => createHash('sha256').update(token).digest('hex');
const json = (res, status, payload, headers = {}) => {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...headers });
  res.end(JSON.stringify(payload));
};
const error = (res, status, message) => json(res, status, { error: message });
const cookie = (token, maxAge = Math.floor(SESSION_MS / 1000)) => `${sessionCookie}=${token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAge}${IS_PROD ? '; Secure' : ''}`;

function headers(res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  if (IS_PROD) res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'");
}

function requestOrigin(req) {
  const proto = TRUST_PROXY ? (req.headers['x-forwarded-proto'] || 'https').split(',')[0].trim() : (req.socket.encrypted ? 'https' : 'http');
  return `${proto}://${req.headers.host}`;
}

function sameOrigin(req) {
  const origin = req.headers.origin;
  return Boolean(origin && origin === requestOrigin(req) && req.headers['sec-fetch-site'] !== 'cross-site');
}

function parseCookies(req) {
  return Object.fromEntries((req.headers.cookie || '').split(';').map(v => v.trim().split(/=(.*)/s).slice(0, 2)).filter(([k, v]) => k && v));
}

async function body(req) {
  let raw = '';
  for await (const chunk of req) {
    raw += chunk;
    if (raw.length > 64 * 1024) throw Object.assign(new Error('Request body is too large'), { status: 413 });
  }
  if (!raw) return {};
  if (!req.headers['content-type']?.toLowerCase().startsWith('application/json')) throw Object.assign(new Error('Expected application/json'), { status: 415 });
  try { return JSON.parse(raw); } catch { throw Object.assign(new Error('Invalid JSON'), { status: 400 }); }
}

function rateLimited(req) {
  const ip = req.socket.remoteAddress || 'unknown';
  const now = Date.now();
  let entry = authAttempts.get(ip);
  if (!entry || now > entry.until) entry = { count: 0, until: now + 15 * 60 * 1000 };
  entry.count++;
  authAttempts.set(ip, entry);
  return entry.count > 10;
}

async function passwordHash(password, salt = randomBytes(16).toString('hex')) {
  const derived = await scrypt(password, salt, 64, { N: 1 << 15, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
  return `${salt}:${derived.toString('hex')}`;
}

async function verifyPassword(password, stored) {
  const [salt, expectedHex] = stored.split(':');
  if (!salt || !expectedHex) return false;
  const expected = Buffer.from(expectedHex, 'hex');
  const actual = await scrypt(password, salt, expected.length, { N: 1 << 15, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}

const dummyHash = await passwordHash(randomBytes(32).toString('hex'));
function publicUser(row) { return { id: row.id, name: row.name, email: row.email }; }
function newSession(userId, res) {
  const token = randomBytes(32).toString('base64url');
  const now = Date.now();
  db.prepare('INSERT INTO sessions(token_hash,user_id,expires_at,created_at) VALUES(?,?,?,?)').run(hashToken(token), userId, now + SESSION_MS, now);
  res.setHeader('Set-Cookie', cookie(token));
}
function currentUser(req) {
  const token = parseCookies(req)[sessionCookie];
  if (!token) return null;
  const key = hashToken(token);
  const now = Date.now();
  const row = db.prepare('SELECT users.id,users.name,users.email,sessions.expires_at FROM sessions JOIN users ON users.id=sessions.user_id WHERE sessions.token_hash=?').get(key);
  if (!row || row.expires_at <= now) {
    db.prepare('DELETE FROM sessions WHERE token_hash=?').run(key);
    return null;
  }
  return row;
}

const liveClients = new Map();
function publish(userId, event) {
  for (const res of liveClients.get(userId) || []) res.write(`data: ${JSON.stringify(event)}\n\n`);
}
function startEvents(req, res, user) {
  res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache, no-transform', Connection: 'keep-alive', 'X-Accel-Buffering': 'no' });
  res.write(': connected\n\n');
  const clients = liveClients.get(user.id) || new Set();
  clients.add(res); liveClients.set(user.id, clients);
  const heartbeat = setInterval(() => res.write(': keep-alive\n\n'), 25000);
  req.on('close', () => { clearInterval(heartbeat); clients.delete(res); if (!clients.size) liveClients.delete(user.id); });
}

function taskFromRow(row) {
  return { id: row.id, title: row.title, desc: row.description, project: row.project, status: row.status, priority: row.priority, due: row.due, progress: row.progress, checks: row.checks, total: row.total, owners: JSON.parse(row.owners) };
}
function validateTask(data) {
  const title = typeof data.title === 'string' ? data.title.trim() : '';
  const desc = typeof data.desc === 'string' ? data.desc.trim() : '';
  const project = data.project;
  const status = data.status;
  const priority = data.priority;
  const due = data.due || '';
  if (!title || title.length > 100) return 'Task name must be between 1 and 100 characters.';
  if (desc.length > 2000) return 'Description is too long.';
  if (!['Product', 'Design', 'Marketing', 'Research'].includes(project)) return 'Choose a valid project.';
  if (!['todo', 'progress', 'done'].includes(status)) return 'Choose a valid status.';
  if (!['Low', 'Medium', 'High'].includes(priority)) return 'Choose a valid priority.';
  if (due && !/^\d{4}-\d{2}-\d{2}$/.test(due)) return 'Choose a valid due date.';
  return null;
}
function taskValues(data, old = {}) {
  const status = data.status;
  return {
    title: data.title.trim(), description: data.desc.trim(), project: data.project, status, priority: data.priority, due: data.due || '',
    progress: status === 'done' ? 100 : (old.status === 'done' ? 0 : (old.progress || 0)),
    checks: old.checks || 0, total: old.total || 0, owners: old.owners || '[]',
  };
}

const server = createServer(async (req, res) => {
  headers(res);
  const url = new URL(req.url, requestOrigin(req));
  const path = decodeURIComponent(url.pathname);
  const method = req.method || 'GET';
  try {
    if (path.startsWith('/api/')) {
      if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(method)) {
        if (!sameOrigin(req)) return error(res, 403, 'Request origin rejected.');
        if (req.headers['sec-fetch-site'] === 'cross-site') return error(res, 403, 'Cross-site request rejected.');
      }

      if (path === '/api/auth/register' && method === 'POST') {
        if (rateLimited(req)) return error(res, 429, 'Too many attempts. Try again in 15 minutes.');
        const data = await body(req);
        const name = typeof data.name === 'string' ? data.name.trim() : '';
        const email = typeof data.email === 'string' ? data.email.trim().toLowerCase() : '';
        const password = typeof data.password === 'string' ? data.password : '';
        if (name.length < 1 || name.length > 80) return error(res, 400, 'Name must be between 1 and 80 characters.');
        if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return error(res, 400, 'Enter a valid email address.');
        if (password.length < 12 || password.length > 128) return error(res, 400, 'Password must be at least 12 characters.');
        const id = randomUUID();
        try {
          db.prepare('INSERT INTO users(id,name,email,password_hash,created_at) VALUES(?,?,?,?,?)').run(id, name, email, await passwordHash(password), new Date().toISOString());
        } catch (err) {
          if (String(err.message).includes('UNIQUE')) return error(res, 409, 'An account with this email already exists.');
          throw err;
        }
        newSession(id, res);
        return json(res, 201, { user: { id, name, email } });
      }

      if (path === '/api/auth/login' && method === 'POST') {
        if (rateLimited(req)) return error(res, 429, 'Too many attempts. Try again in 15 minutes.');
        const data = await body(req);
        const email = typeof data.email === 'string' ? data.email.trim().toLowerCase() : '';
        const password = typeof data.password === 'string' ? data.password : '';
        if (email.length > 254 || password.length > 128) return error(res, 401, 'Email or password is incorrect.');
        const row = db.prepare('SELECT * FROM users WHERE email=?').get(email);
        const matches = await verifyPassword(password, row?.password_hash || dummyHash);
        if (!row || !matches) return error(res, 401, 'Email or password is incorrect.');
        newSession(row.id, res);
        return json(res, 200, { user: publicUser(row) });
      }

      if (path === '/api/auth/logout' && method === 'POST') {
        const token = parseCookies(req)[sessionCookie];
        if (token) db.prepare('DELETE FROM sessions WHERE token_hash=?').run(hashToken(token));
        res.setHeader('Set-Cookie', cookie('', 0));
        return json(res, 200, { ok: true });
      }

      const user = currentUser(req);
      if (!user) return error(res, 401, 'Please sign in to continue.');
      if (path === '/api/auth/me' && method === 'GET') return json(res, 200, { user: publicUser(user) });
      if (path === '/api/events' && method === 'GET') return startEvents(req, res, user);
      if (path === '/api/tasks' && method === 'GET') {
        const rows = db.prepare('SELECT * FROM tasks WHERE user_id=? ORDER BY created_at DESC').all(user.id);
        return json(res, 200, { tasks: rows.map(taskFromRow) });
      }
      if (path === '/api/tasks' && method === 'POST') {
        const data = await body(req); const invalid = validateTask(data); if (invalid) return error(res, 400, invalid);
        const id = randomUUID(), now = new Date().toISOString(), values = taskValues(data);
        db.prepare(`INSERT INTO tasks(id,user_id,title,description,project,status,priority,due,progress,checks,total,owners,created_at,updated_at)
          VALUES(@id,@user_id,@title,@description,@project,@status,@priority,@due,@progress,@checks,@total,@owners,@created_at,@updated_at)`)
          .run({ id, user_id: user.id, ...values, created_at: now, updated_at: now });
        const task = taskFromRow(db.prepare('SELECT * FROM tasks WHERE id=? AND user_id=?').get(id, user.id));
        publish(user.id, { type: 'tasks.changed' });
        return json(res, 201, { task });
      }
      const taskMatch = path.match(/^\/api\/tasks\/([0-9a-f-]{36})$/i);
      if (taskMatch && method === 'PATCH') {
        const id = taskMatch[1];
        const oldRow = db.prepare('SELECT * FROM tasks WHERE id=? AND user_id=?').get(id, user.id);
        if (!oldRow) return error(res, 404, 'Task not found.');
        const data = await body(req); const combined = { ...taskFromRow(oldRow), ...data }; const invalid = validateTask(combined); if (invalid) return error(res, 400, invalid);
        const values = taskValues(combined, taskFromRow(oldRow));
        db.prepare(`UPDATE tasks SET title=@title,description=@description,project=@project,status=@status,priority=@priority,due=@due,
          progress=@progress,updated_at=@updated_at WHERE id=@id AND user_id=@user_id`).run({
          title: values.title, description: values.description, project: values.project, status: values.status,
          priority: values.priority, due: values.due, progress: values.progress,
          id, user_id: user.id, updated_at: new Date().toISOString(),
        });
        const task = taskFromRow(db.prepare('SELECT * FROM tasks WHERE id=? AND user_id=?').get(id, user.id));
        publish(user.id, { type: 'tasks.changed' });
        return json(res, 200, { task });
      }
      if (taskMatch && method === 'DELETE') {
        const result = db.prepare('DELETE FROM tasks WHERE id=? AND user_id=?').run(taskMatch[1], user.id);
        if (!result.changes) return error(res, 404, 'Task not found.');
        publish(user.id, { type: 'tasks.changed' });
        return json(res, 200, { ok: true });
      }
      return error(res, 404, 'API route not found.');
    }

    if (method !== 'GET' && method !== 'HEAD') return error(res, 405, 'Method not allowed.');
    if (!['/', '/index.html', '/app.js'].includes(path)) return error(res, 404, 'Not found.');
    const requested = path === '/' ? '/index.html' : path;
    const file = resolve(publicDir, `.${requested}`);
    if (!file.startsWith(publicDir + sep) || !existsSync(file)) return error(res, 404, 'Not found.');
    res.writeHead(200, { 'Content-Type': mime[extname(file)] || 'application/octet-stream', 'Cache-Control': 'no-cache' });
    if (method === 'HEAD') return res.end();
    createReadStream(file).pipe(res);
  } catch (err) {
    if (res.headersSent) { res.end(); return; }
    if (err.status) return error(res, err.status, err.message);
    console.error('Request failed:', err);
    return error(res, 500, 'Something went wrong. Please try again.');
  }
});

setInterval(() => db.prepare('DELETE FROM sessions WHERE expires_at < ?').run(Date.now()), 60 * 60 * 1000).unref();
server.listen(PORT, HOST, () => console.log(`Daymark running at http://${HOST}:${PORT}`));
function shutdown() { server.close(() => { db.close(); process.exit(0); }); }
process.on('SIGINT', shutdown); process.on('SIGTERM', shutdown);
