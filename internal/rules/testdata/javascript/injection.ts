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
