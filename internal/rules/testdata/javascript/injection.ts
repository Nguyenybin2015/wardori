import { Controller, Get, Query, Body } from '@nestjs/common';
import type { Request, Response } from 'express';

@Controller('users')
export class UsersController {
  @Get()
  async list(@Query('name') name: string, @Query('page') page: number) {
    // ruleid: wdr-js-sql-injection
    await this.db.query(`SELECT * FROM users WHERE name = '${name}'`);
    // ok: wdr-js-sql-injection
    await this.db.query(`SELECT * FROM users LIMIT 10 OFFSET ${page}`);
    // ok: wdr-js-sql-injection
    return this.db.query('SELECT * FROM users WHERE name = $1', [name]);
  }
}

export const proxy = async (req: Request, res: Response): Promise<void> => {
  const { url } = req.query as { url: string };
  // ruleid: wdr-js-ssrf
  await fetch(url);
  // ruleid: wdr-js-open-redirect
  res.redirect(url as string);
};

export async function GET(request: NextRequest) {
  // ruleid: wdr-js-ssrf
  return fetch(request.nextUrl.searchParams.get('u')!);
}

export async function storedCode(id: number): Promise<string> {
  const user = await UserModel.findByPk(id);
  let name = user.username;
  const code = name?.substring(2, name.length - 1);
  // ruleid: wdr-js-stored-code-injection
  name = eval(code);
  // ok: wdr-js-stored-code-injection
  eval(JSON.stringify(user));
  return name;
}

// Guards that only look like a check must not clear the value.
const SAFE_NAMES = ['a', 'b'];
app.get('/guard-and', (req, res) => {
  const a = req.query.a;
  if (!SAFE_NAMES.includes(a) && req.query.strict) return res.sendStatus(400);
  // ruleid: wdr-js-sql-injection
  db.query('SELECT ' + a);
  // ruleid: wdr-js-command-injection
  exec('ping ' + a);
  // ruleid: wdr-js-path-traversal
  fs.readFileSync(a);
  // ruleid: wdr-js-xss-response
  res.send(a);
  // ruleid: wdr-js-code-injection
  eval(a);
});
app.get('/guard-nested', (req, res) => {
  const a = req.query.a;
  if (!SAFE_NAMES.includes(a)) {
    if (req.query.strict) return res.sendStatus(400);
  }
  // ruleid: wdr-js-sql-injection
  db.query('SELECT ' + a);
});
app.get('/guard-body', (req, res) => {
  const a = req.query.a;
  if (!SAFE_NAMES.includes(a)) {
    // ruleid: wdr-js-sql-injection
    db.query('SELECT ' + a);
    return;
  }
  const b = req.query.b;
  // ruleid: wdr-js-xss-response
  if (!SAFE_NAMES.includes(b)) return res.send(b);
});
app.get('/guard-else', (req, res) => {
  const a = req.query.a;
  if (SAFE_NAMES.includes(a)) {
    log();
  } else {
    // ruleid: wdr-js-sql-injection
    db.query('SELECT ' + a);
  }
});
app.get('/guard-positive-only', (req, res) => {
  const a = req.query.a;
  if (!SAFE_NAMES.includes(a)) {
    log();
  }
  // ruleid: wdr-js-sql-injection
  db.query('SELECT ' + a);
});
app.get('/guard-list-from-request', (req, res) => {
  const allowed = req.query.allowed;
  const a = req.query.a;
  if (!allowed.includes(a)) return res.sendStatus(400);
  // ruleid: wdr-js-sql-injection
  db.query('SELECT ' + a);
});
function guardListParam(allowed, req) {
  const a = req.query.a;
  if (!allowed.includes(a)) return;
  // ruleid: wdr-js-sql-injection
  db.query('SELECT ' + a);
}
app.get('/guard-list-mutated', (req, res) => {
  SAFE_NAMES.push(req.query.k);
  const a = req.query.a;
  if (!SAFE_NAMES.includes(a)) return res.sendStatus(400);
  // ruleid: wdr-js-sql-injection
  db.query('SELECT ' + a);
});
app.get('/guard-reassigned', (req, res) => {
  let a = req.query.a;
  if (!SAFE_NAMES.includes(a)) return res.sendStatus(400);
  a = req.query.b;
  // ruleid: wdr-js-sql-injection
  db.query('SELECT ' + a);
});
app.get('/guard-closure', (req, res) => {
  let a = req.query.a;
  defer(() => {
    a = req.query.b;
  });
  if (!SAFE_NAMES.includes(a)) return res.sendStatus(400);
  // ruleid: wdr-js-sql-injection
  db.query('SELECT ' + a);
});

// The same guards in the shapes that do hold.
app.get('/guard-ok-nested-arrow', async (req, res) => {
  const run = () => {
    const a = req.query.a;
    if (!SAFE_NAMES.includes(a)) return;
    // ok: wdr-js-sql-injection
    db.query('SELECT ' + a);
  };
  run();
});
app.get('/guard-ok-let', async (req, res) => {
  let a = req.query.a;
  if (!SAFE_NAMES.includes(a)) {
    log('no');
    return res.sendStatus(400);
  }
  // ok: wdr-js-sql-injection
  db.query('SELECT ' + a.toUpperCase());
});
app.get('/guard-ok-or', async (req, res) => {
  const a = req.query.a;
  if (!SAFE_NAMES.includes(a) || req.query.x) throw new Error('no');
  // ok: wdr-js-sql-injection
  db.query('SELECT ' + a);
  const b = req.query.b;
  if (req.query.x || !SAFE_NAMES.includes(b)) throw new Error('no');
  // ruleid: wdr-js-sql-injection
  db.query('SELECT ' + b);
});
class GuardController {
  async list(req) {
    const a = req.query.a;
    if (!SAFE_NAMES.includes(a)) return null;
    // ok: wdr-js-sql-injection
    return db.query('SELECT ' + a);
  }
}

app.get('/list-no-exit', (req, res) => {
  const cols = req.query.cols.split(',');
  cols.some((c) => !COLUMNS.includes(c));
  // ruleid: wdr-js-sql-injection
  db.query(`SELECT ${cols.join(', ')} FROM t`);
  const more = req.query.more.split(',');
  const bad = more.filter((c) => !COLUMNS.includes(c));
  // ruleid: wdr-js-sql-injection
  db.query(`SELECT ${more.join(', ')} FROM t`);
  const s = req.query.s;
  if (!COLUMNS.includes(s)) log(s);
  // ruleid: wdr-js-sql-injection
  db.query(`SELECT ${s} FROM t`);
});
app.get('/list-break', (req, res) => {
  const cols = req.query.cols.split(',');
  for (const c of cols) {
    if (!COLUMNS.includes(c)) return res.sendStatus(400);
    if (c === '*') break;
  }
  // ruleid: wdr-js-sql-injection
  db.query(`SELECT ${cols.join(', ')} FROM t`);
});
app.get('/list-late', (req, res) => {
  const s = req.query.s;
  const ok = COLUMNS.includes(s);
  // ruleid: wdr-js-sql-injection
  db.query(`SELECT ${s} FROM t`);
  if (!ok) return res.sendStatus(400);
});
app.get('/list-from-request', (req, res) => {
  const columns = req.query.allowed;
  const cols = req.query.cols.split(',');
  if (!cols.every((c) => columns.includes(c))) return res.sendStatus(400);
  // ruleid: wdr-js-sql-injection
  db.query(`SELECT ${cols.join(', ')} FROM t`);
  for (const c of cols) {
    if (!columns.includes(c)) return res.sendStatus(400);
  }
  // ruleid: wdr-js-sql-injection
  db.query(`SELECT ${cols.join(', ')} FROM t`);
});

const FILES = path.resolve('/srv/files');
app.get('/prefix-weak', (req, res) => {
  const a = path.resolve(FILES, req.query.a);
  if (!a.startsWith(FILES)) return res.sendStatus(400);
  // ruleid: wdr-js-path-traversal
  fs.readFileSync(a);
  const b = req.query.b;
  if (!b.startsWith('/data/')) return res.sendStatus(400);
  // ruleid: wdr-js-path-traversal
  fs.readFileSync(b);
  const c = path.resolve(FILES, req.query.c);
  if (!c.startsWith(req.query.root + path.sep)) return res.sendStatus(400);
  // ruleid: wdr-js-path-traversal
  fs.readFileSync(c);
  const d = path.resolve(FILES, req.query.d);
  if (!d.startsWith(FILES + path.sep)) {
    // ruleid: wdr-js-path-traversal
    fs.unlinkSync(d);
    return;
  }
  const e = path.resolve(FILES, req.query.e);
  if (e.startsWith(FILES + path.sep)) {
    log();
  } else {
    // ruleid: wdr-js-path-traversal
    fs.readFileSync(e);
  }
});
app.get('/prefix-local-root', (req, res) => {
  const root = req.query.r;
  const a = path.resolve(root, req.query.a);
  if (!a.startsWith(root + path.sep)) return res.sendStatus(400);
  // ruleid: wdr-js-path-traversal
  fs.readFileSync(a);
});
app.get('/relative-weak', (req, res) => {
  const a = path.resolve(FILES, req.query.a);
  const out = path.relative(FILES, a);
  if (out) console.log(out);
  // ruleid: wdr-js-path-traversal
  fs.readFileSync(a);
  const b = path.resolve(FILES, req.query.b);
  const rel = path.relative(FILES, b);
  if (rel.length === 0) return res.sendStatus(400);
  // ruleid: wdr-js-path-traversal
  fs.readFileSync(b);
});
app.get('/prefix-ok', (req, res) => {
  const a = path.resolve(FILES, req.query.a);
  if (!a.startsWith(FILES + path.sep)) return res.status(400).end();
  // ok: wdr-js-path-traversal
  fs.readFileSync(a);
  const b = path.resolve(FILES, req.query.b);
  const rel = path.relative(FILES, b);
  if (rel.startsWith('..') || path.isAbsolute(rel)) return res.sendStatus(400);
  // ok: wdr-js-path-traversal
  fs.readFileSync(b);
});
app.post('/unzip', (req, res) => {
  const zip = new AdmZip(req.body.file);
  const root = path.resolve('/srv/out');
  zip.getEntries().forEach((entry) => {
    const weak = path.resolve(root, entry.entryName);
    if (!weak.startsWith(root)) return;
    // ruleid: wdr-js-path-traversal, wdr-js-zip-slip
    fs.writeFileSync(weak, entry.getData());
    const ok = path.resolve(OUT, entry.entryName);
    if (!ok.startsWith(OUT + path.sep)) return;
    // ok: wdr-js-zip-slip
    fs.writeFileSync(ok, entry.getData());
  });
});

// Guard shapes that used to pass: each one lets the request value through.
const SAFE = ['a', 'b'];
app.get('/a09', (req, res) => {
  const a = req.query.a;
  // ruleid: wdr-js-sql-injection
  if (!SAFE.includes(a) || db.query('SELECT ' + a)) return;
});
app.get('/a11', (req, res) => {
  const a = req.query.a;
  try {
    if (!SAFE.includes(a)) throw new Error('bad');
  } catch (e) {}
  // ruleid: wdr-js-sql-injection
  db.query('SELECT ' + a);
});
app.get('/b01', (req, res) => {
  const { allowed } = req.query;
  const a = req.query.a;
  if (!allowed.includes(a)) return;
  // ruleid: wdr-js-sql-injection
  db.query('SELECT ' + a);
});
function b04_fn({ allowed }, req) {
  const a = req.query.a;
  if (!allowed.includes(a)) return;
  // ruleid: wdr-js-sql-injection
  db.query('SELECT ' + a);
}
app.get('/b11', (req, res) => {
  Object.assign(SAFE, [req.query.k]);
  const a = req.query.a;
  if (!SAFE.includes(a)) return;
  // ruleid: wdr-js-sql-injection
  db.query('SELECT ' + a);
});
function c20_named_closure(req, res) {
  let a = req.query.a;
  const f = () => { a = req.query.b; };
  f();
  if (!SAFE.includes(a)) return;
  // ruleid: wdr-js-sql-injection
  db.query('SELECT ' + a);
}
class C21Ctrl {
  m(req) {
    let a = req.query.a;
    const f = () => { a = req.query.b; };
    f();
    if (!SAFE.includes(a)) return;
    // ruleid: wdr-js-sql-injection
    db.query('SELECT ' + a);
  }
}
app.get('/c23', (req, res) => {
  let a;
  a = req.query.a;
  defer(() => { a = req.query.b; });
  if (!SAFE.includes(a)) return;
  // ruleid: wdr-js-sql-injection
  db.query('SELECT ' + a);
});
app.get('/e02', (req, res) => {
  const a = req.query.a;
  // ruleid: wdr-js-sql-injection
  if (a !== 'asc' && a !== 'desc') throw new Error(db.query('SELECT ' + a));
});
app.get('/e04', (req, res) => {
  for (const r of [1]) {
    const allowed = req.query.l;
    const a = req.query.a;
    if (!allowed.includes(a)) continue;
    // ruleid: wdr-js-sql-injection
    db.query('SELECT ' + a);
  }
});
app.get('/e05', (req, res) => {
  for (const r of [1]) {
    const a = req.query.a;
    if (!foo.randomMethod(a)) continue;
    // ruleid: wdr-js-sql-injection
    db.query('SELECT ' + a);
  }
});
app.get('/e08', (req, res) => {
  for (const r of [1]) {
    const a = req.query.a;
    if (a !== 'x' && req.query.strict) continue;
    // ruleid: wdr-js-sql-injection
    db.query('SELECT ' + a);
  }
});
app.get('/e13', (req, res) => {
  const a = req.query.a;
  const ok = !SAFE.includes(a);
  if (!ok) return;
  // ruleid: wdr-js-sql-injection
  db.query('SELECT ' + a);
});
app.get('/e22', (req, res) => {
  const a = req.query.a;
  if (!!/^[a-z]+$/.test(a)) return;
  // ruleid: wdr-js-sql-injection
  db.query('SELECT ' + a);
});
app.get('/e24', (req, res) => {
  const a = req.query.a;
  if (!/^asc|desc$/.test(a)) return;
  // ruleid: wdr-js-sql-injection
  db.query('SELECT ' + a);
});
app.get('/e26', (req, res) => {
  const cols = req.query.cols.split(',');
  const bad = cols.some((c) => !COLUMNS.includes(c));
  if (!bad) return;
  // ruleid: wdr-js-sql-injection
  db.query(`SELECT ${cols.join(',')} FROM t`);
});
app.get('/e30', (req, res) => {
  const cols = req.query.cols.split(',');
  const bad = cols.findIndex((c) => !COLUMNS.includes(c));
  if (bad) return;
  // ruleid: wdr-js-sql-injection
  db.query(`SELECT ${cols.join(',')} FROM t`);
});
app.get('/e32', (req, res) => {
  const cols = req.query.cols.split(',');
  if (!cols.some((c) => !COLUMNS.includes(c))) return;
  // ruleid: wdr-js-sql-injection
  db.query(`SELECT ${cols.join(',')} FROM t`);
});
app.get('/e35', (req, res) => {
  const cols = req.query.cols.split(',');
  for (const c of cols) {
    if (!COLUMNS.includes(c) && req.query.strict) return;
  }
  // ruleid: wdr-js-sql-injection
  db.query(`SELECT ${cols.join(',')} FROM t`);
});
app.get('/e36', (req, res) => {
  const cols = req.query.cols.split(',');
  for (const c of cols) {
    if (req.query.strict) {
      if (!COLUMNS.includes(c)) return;
    }
  }
  // ruleid: wdr-js-sql-injection
  db.query(`SELECT ${cols.join(',')} FROM t`);
});
app.get('/e39', (req, res) => {
  const cols = req.query.cols.split(',');
  for (const c of cols) {
    if (!COLUMNS.includes(c)) {
      // ruleid: wdr-js-sql-injection
      db.query('SELECT ' + c);
      return;
    }
  }
});
app.get('/e40', (req, res) => {
  const entries = Object.entries(req.body);
  for (const [c, v] of entries) {
    // ruleid: wdr-js-sql-injection
    db.query(`SELECT ${entries.map(([k]) => k).join(',')} FROM t`);
    if (!COLUMNS.includes(c)) return;
  }
});
app.post('/e42', (req, res) => {
  const allowed = req.query.allowed;
  const rows = req.body.rows;
  for (const row of rows) {
    for (const c of Object.keys(row)) {
      if (!allowed.includes(c)) return;
    }
  }
  for (const r of rows) {
    // ruleid: wdr-js-sql-injection
    db.query(`INSERT INTO t (${Object.keys(r).join(',')}) VALUES (?)`);
  }
});
app.post('/e43', (req, res) => {
  const rows = req.body.rows;
  for (const row of rows) {
    for (const c of Object.keys(row)) {
      if (!COLUMNS.includes(c)) { if (false) return; }
    }
  }
  for (const r of rows) {
    // ruleid: wdr-js-sql-injection
    db.query(`INSERT INTO t (${Object.keys(r).join(',')}) VALUES (?)`);
  }
});
app.post('/e44', (req, res) => {
  const rows = req.body.rows;
  for (const row of rows) {
    for (const c of Object.keys(row)) {
      if (!COLUMNS.includes(c)) return;
      break;
    }
    break;
  }
  for (const r of rows) {
    // ruleid: wdr-js-sql-injection
    db.query(`INSERT INTO t (${Object.keys(r).join(',')}) VALUES (?)`);
  }
});
app.post('/e45', (req, res) => {
  let rows = req.body.rows;
  for (const row of rows) {
    for (const c of Object.keys(row)) {
      if (!COLUMNS.includes(c)) return;
    }
  }
  rows = req.body.evil;
  for (const r of rows) {
    // ruleid: wdr-js-sql-injection
    db.query(`INSERT INTO t (${Object.keys(r).join(',')}) VALUES (?)`);
  }
});
app.post('/e46', (req, res) => {
  const rows = req.body.rows;
  for (const row of rows) {
    for (const c of Object.keys(row)) {
      if (!COLUMNS.includes(c)) return;
    }
  }
  for (const r of rows) {
    // ruleid: wdr-js-sql-injection
    db.query(`INSERT INTO t (${Object.keys(req.body.evil).join(',')}) VALUES (?)`);
  }
});
app.get('/f01', (req, res) => {
  const p = path.resolve(FILES, req.query.a);
  if (!p.startsWith(FILES + path.sep) && req.query.strict) return;
  // ruleid: wdr-js-path-traversal
  fs.readFileSync(p);
});
app.get('/f05', (req, res) => {
  const p = path.resolve(FILES, req.query.a);
  // ruleid: wdr-js-path-traversal
  if (!p.startsWith(FILES + path.sep)) return fs.readFileSync(p);
});
app.get('/f07', (req, res) => {
  const p = path.resolve(FILES, req.query.a);
  // ruleid: wdr-js-path-traversal
  if (!p.startsWith(FILES + path.sep) || fs.readFileSync(p)) return;
});
app.get('/f08', (req, res) => {
  const { root } = req.query;
  const p = path.resolve(root, req.query.a);
  if (!p.startsWith(root + path.sep)) return;
  // ruleid: wdr-js-path-traversal
  fs.readFileSync(p);
});
app.get('/f13', (req, res) => {
  const p = path.resolve(FILES, req.query.a);
  const rel = path.relative(FILES, p);
  if (rel.startsWith('../') || path.isAbsolute(rel)) return;
  // ruleid: wdr-js-path-traversal
  fs.readFileSync(p);
});
app.get('/f14', (req, res) => {
  const p = path.resolve(FILES, req.query.a);
  const rel = path.relative(FILES, p);
  const out = rel.startsWith('..') && path.isAbsolute(rel);
  if (out) return;
  // ruleid: wdr-js-path-traversal
  fs.readFileSync(p);
});
app.get('/f16', (req, res) => {
  const p = path.resolve(FILES, req.query.a);
  const rel = path.relative(FILES, p);
  // ruleid: wdr-js-path-traversal
  if (rel.startsWith('..') || path.isAbsolute(rel)) return fs.readFileSync(p);
});
app.post('/f21', (req, res) => {
  const zip = new AdmZip(req.body.file);
  zip.getEntries().forEach((entry) => {
    const t = path.resolve(OUT, entry.entryName);
    if (!t.startsWith(OUT + path.sep) && req.query.strict) return;
    // ruleid: wdr-js-path-traversal, wdr-js-zip-slip
    fs.writeFileSync(t, entry.getData());
  });
});
app.post('/f23', (req, res) => {
  const zip = new AdmZip(req.body.file);
  zip.getEntries().forEach((entry) => {
    const t = path.resolve(OUT, entry.entryName);
    if (!!t.startsWith(OUT + path.sep)) return;
    // ruleid: wdr-js-path-traversal, wdr-js-zip-slip
    fs.writeFileSync(t, entry.getData());
  });
});
app.get('/p01', (req, res) => {
  const p = path.resolve(FILES, req.query.a);
  if (!p.startsWith(`${FILES}/`)) return;
  // ok: wdr-js-path-traversal
  fs.readFileSync(p);
});
app.get('/p02', (req, res) => {
  const p = path.resolve(FILES, req.query.a);
  if (!p.startsWith(`${FILES}${path.sep}`)) return;
  // ok: wdr-js-path-traversal
  fs.readFileSync(p);
});
app.get('/p03', (req, res) => {
  let p = path.resolve(FILES, req.query.a);
  if (!p.startsWith(FILES + path.sep)) return;
  // ok: wdr-js-path-traversal
  fs.readFileSync(p);
});
app.get('/p16', (req, res) => {
  const a = req.query.a;
  const ok = SAFE.includes(a);
  if (!ok) return;
  // ok: wdr-js-sql-injection
  db.query('SELECT ' + a);
});

const COLUMNS = ['id', 'name'];
const OUT = path.resolve('/srv/out');
// Guard shapes that passed or broke again: string/comment parens, `if(` without a space, a reassigned path, a loop value in a sink, a list the request fills, a try that also throws.
app.get('/r01', (req, res) => {
  const a = req.query.a;
  if (!SAFE.includes(a)) { console.log('err) return'); log('x'); }
  // ruleid: wdr-js-sql-injection
  db.query('SELECT ' + a);
});
app.get('/r04', (req, res) => {
  const a = req.query.a;
  if (!SAFE.includes(a)) { if(req.query.strict) return; log('x'); }
  // ruleid: wdr-js-sql-injection
  db.query('SELECT ' + a);
});
app.get('/r08', (req, res) => {
  let p = path.resolve(FILES, 'default.txt');
  if (!req.query.a) return;
  p = FILES + path.sep + req.query.a;
  if (!p.startsWith(FILES + path.sep)) return;
  // ruleid: wdr-js-path-traversal
  fs.readFileSync(p);
});
app.get('/r09', (req, res) => {
  let p = path.resolve(FILES, 'default.txt');
  p = FILES + path.sep + req.query.a;
  // ruleid: wdr-js-path-traversal
  fs.readFileSync(p.startsWith(FILES + path.sep) ? p : '');
});
app.get('/r11', (req, res) => {
  const cols = req.query.cols.split(',');
  for (const c of cols) {
    if (!COLUMNS.includes(c)) {
      // ruleid: wdr-js-sql-injection
      db.query(`SELECT ${c} FROM t`);
      return;
    }
  }
});
app.get('/r13', (req, res) => {
  const cols = req.query.cols.split(',');
  for (const c of cols) {
    // ruleid: wdr-js-sql-injection
    if (!COLUMNS.includes(c) || db.query('SELECT ' + c)) return;
  }
});
app.get('/r14', (req, res) => {
  const allowed = Object.freeze([req.query.k]);
  const a = req.query.a;
  if (!allowed.includes(a)) return;
  // ruleid: wdr-js-sql-injection
  db.query('SELECT ' + a);
});
app.get('/r15', (req, res) => {
  const ALLOWED = req.query.allowed;
  const list = ALLOWED;
  const a = req.query.a;
  if (!list.includes(a)) return;
  // ruleid: wdr-js-sql-injection
  db.query('SELECT ' + a);
});
app.get('/r16_fp', (req, res) => {
  const a = req.query.a;
  if (!SAFE.includes(a)) { console.log('bad :)'); return; }
  // ok: wdr-js-sql-injection
  db.query('SELECT ' + a);
});
app.get('/r17_fp', async (req, res) => {
  try {
    const a = req.query.a;
    if (!SAFE.includes(a)) return res.status(400).end();
    if (!req.user) throw new Error('unauth');
    // ok: wdr-js-sql-injection
    await db.query('SELECT ' + a);
  } catch (e) {
    res.status(500).end();
  }
});

// A check of the host, the path or the key counts only when every refused value leaves.
const HOSTS = ['a.example.com'];
const REFUSED_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
app.get('/w2-host', async (req, res) => {
  const target = new URL(req.query.url);
  if (!HOSTS.includes(target.hostname) && req.query.strict) return;
  // ruleid: wdr-js-ssrf
  await fetch(target);
});
app.get('/w2-own-host', async (req, res) => {
  const target = new URL(req.query.url);
  const expected = req.query.host;
  if (target.hostname !== expected) return;
  // ruleid: wdr-js-ssrf
  await fetch(target);
});
app.get('/w2-else', (req, res) => {
  const next = req.query.next;
  if (isSafeUrl(next)) {
    log();
  } else {
    // ruleid: wdr-js-open-redirect
    res.redirect(next);
  }
});
app.get('/w2-no-exit', (req, res) => {
  const next = req.query.next;
  if (!next.startsWith('/')) log();
  if (next.startsWith('//') || next.includes('\\')) log();
  // ruleid: wdr-js-open-redirect
  res.redirect(next);
});
app.get('/w2-own-origin', (req, res) => {
  const next = req.query.next;
  const url = new URL(next, 'https://app.example.com');
  if (url.origin !== req.query.base) return;
  // ruleid: wdr-js-open-redirect
  res.redirect(next);
});
app.get('/w2-key-and', (req, res) => {
  const { section, key, value } = req.body;
  if (REFUSED_KEYS.has(section) && req.query.strict) return;
  // ruleid: wdr-js-prototype-pollution
  settings[section][key] = value;
});
app.get('/w2-key-inverted', (req, res) => {
  const { section, key, value } = req.body;
  if (!REFUSED_KEYS.has(section)) return;
  // ruleid: wdr-js-prototype-pollution
  settings[section][key] = value;
});
function w2Merge(target, source) {
  for (const key in source) {
    // ruleid: wdr-js-merge-prototype-pollution
    if (typeof source[key] === 'object') w2Merge(target[key], source[key]);
    else target[key] = source[key];
  }
}
app.get('/w2-merge', (req, res) => {
  if (hasUnsafeKey(req.body) && req.query.strict) return;
  w2Merge(settings, req.body);
});
app.get('/w2-lookup', (req, res) => {
  const url = new URL(req.query.url);
  if (isPrivateUrl(url)) log();
  // ruleid: wdr-js-ssrf-lookup-skips-ip
  https.get(url, { lookup: publicLookup }, () => {});
});
app.get('/w2-swallowed-loop', (req, res) => {
  const names = req.query.names.split(',');
  try {
    for (const c of names) {
      if (!SAFE.includes(c)) throw new Error('bad');
    }
  } catch (e) {}
  // ruleid: wdr-js-sql-injection
  db.query(`SELECT ${names.join(', ')} FROM t`);
});
app.get('/w2-logs-throw', (req, res) => {
  try {
    const a = req.query.a;
    if (!SAFE.includes(a)) { console.warn('do not throw'); return; }
    // ok: wdr-js-sql-injection
    db.query('SELECT ' + a);
  } catch (e) {}
});
app.get('/w2-leaves', async (req, res) => {
  const raw = req.query.url;
  const target = new URL(raw);
  if (target.protocol !== 'https:' || !HOSTS.includes(target.hostname)) return res.sendStatus(400);
  // ok: wdr-js-ssrf
  await fetch(target);
  // ok: wdr-js-ssrf
  await fetch(raw);
  const next = req.query.next;
  if (!next.startsWith('/') || next.startsWith('//') || next.includes('\\')) return res.sendStatus(400);
  // ok: wdr-js-open-redirect
  res.redirect(next);
  const page = req.query.page;
  if (!page || !isSafeUrl(page)) return res.sendStatus(400);
  // ok: wdr-js-open-redirect
  res.redirect(page);
});
app.get('/w3-do', async (req, res) => {
  const u = new URL(req.query.url);
  do {
    if (!HOSTS.includes(u.hostname)) continue;
  } while (false);
  // ruleid: wdr-js-ssrf
  await fetch(u);
});
app.get('/w3-raw-inside', async (req, res) => {
  const raw = req.query.url;
  const u = new URL(raw);
  // ruleid: wdr-js-ssrf
  if (!HOSTS.includes(u.hostname)) return fetch(raw);
  const next = req.query.next;
  const t = new URL(next, 'https://app.example.com');
  // ruleid: wdr-js-open-redirect
  if (t.origin !== 'https://app.example.com') return res.redirect(next);
  res.end();
});
app.get('/w3-path', (req, res) => {
  const u = new URL(req.query.next, 'https://app.example.com');
  if (u.origin !== 'https://app.example.com') return res.sendStatus(400);
  // ruleid: wdr-js-open-redirect
  res.redirect(u.pathname);
});
app.get('/w3-inverted', (req, res) => {
  const a = req.query.a;
  if (!a.startsWith('/') && !a.startsWith('//') && !a.includes('\\')) {
    // ruleid: wdr-js-open-redirect
    res.redirect(a);
  }
  const b = req.query.b;
  if (!isUnsafeUrl(b)) return;
  // ruleid: wdr-js-open-redirect
  res.redirect(b);
  let c = req.query.c;
  const ok = c.startsWith('/') && !c.startsWith('//') && !c.includes('\\');
  if (!ok) return;
  c = req.query.d;
  // ruleid: wdr-js-open-redirect
  res.redirect(c);
});
app.get('/w3-key', (req, res) => {
  const { section, key, value } = req.body;
  // ruleid: wdr-js-prototype-pollution
  if (section === '__proto__' || (settings[section][key] = value)) return;
});
app.get('/w3-block', (req, res) => {
  const { section, key, value } = req.body;
  if (!BLOCK_KEYS.has(section)) return;
  // ruleid: wdr-js-prototype-pollution
  settings[section][key] = value;
});
app.get('/w3-fallback', (req, res) => {
  let next = req.query.next;
  if (!/^\/(?![/\\])/.test(next)) next = '/';
  // ok: wdr-js-open-redirect
  res.redirect(next);
});
app.get('/w3-regex-ok', (req, res) => {
  const n = req.query.n;
  // ok: wdr-js-open-redirect
  res.redirect(n.startsWith('/') && !/^\/\//.test(n) && !/\\/.test(n) ? n : '/');
});
app.get('/w3-block-ok', (req, res) => {
  if (!req.query.skip) {
    const n = req.query.n;
    if (n.startsWith('/') && !n.startsWith('//') && !n.includes('\\')) {
      // ok: wdr-js-open-redirect
      res.redirect(n);
    }
    const page = req.query.page;
    if (isSafeUrl(page)) {
      // ok: wdr-js-open-redirect
      res.redirect(page);
    }
  }
});
