const { exec, execFile, spawn } = require('child_process');

app.get('/sql', async (req, res) => {
  const id = req.query.id;
  // ruleid: wdr-js-sql-injection
  await db.query("SELECT * FROM users WHERE id = '" + id + "'");
  // ruleid: wdr-js-sql-injection
  await db.query(`SELECT * FROM users ORDER BY ${req.query.sort}`);
  // ruleid: wdr-js-sql-injection
  await db.query({ text: `SELECT ${id}`, values: [] });
  // ruleid: wdr-js-sql-injection
  await prisma.$queryRawUnsafe('SELECT * FROM t WHERE a = ' + req.body.a);
  // ok: wdr-js-sql-injection
  await db.query('SELECT * FROM users WHERE id = $1', [id]);
  // ok: wdr-js-sql-injection
  await db.query({ text: 'SELECT * FROM users WHERE id = $1', values: [id] });
  // ok: wdr-js-sql-injection
  await db.query('SELECT * FROM users WHERE id = ' + parseInt(id, 10));
  // ok: wdr-js-sql-injection
  await db.query('SELECT * FROM users WHERE id = ' + db.escape(id));
  const sort = req.query.sort;
  if (!SORT_COLUMNS.includes(sort)) {
    return res.status(400).end();
  }
  // ok: wdr-js-sql-injection
  await db.query(`SELECT * FROM users ORDER BY ${sort}`);
});

function findByName(name) {
  // ruleid: wdr-js-sql-injection
  return db.query("SELECT * FROM users WHERE name = '" + name + "'");
}
app.get('/helper', (req, res) => findByName(req.query.name));

app.post('/cmd', (req, res) => {
  // ruleid: wdr-js-command-injection
  exec('ping -c 1 ' + req.body.host, () => {});
  // ruleid: wdr-js-command-injection
  spawn('sh', ['-c', `ping ${req.body.host}`]);
  // ruleid: wdr-js-command-injection
  spawn('ping', [req.body.host], { shell: true });
  // ok: wdr-js-command-injection
  execFile('ping', ['-c', '1', req.body.host]);
  // ok: wdr-js-command-injection
  exec('ping -c 1 ' + shellescape([req.body.host]));
  // ok: wdr-js-command-injection
  const m = /a+/.exec(req.body.host);
  // ok: wdr-js-command-injection
  exec('uptime');
});

app.get('/file', (req, res) => {
  // ruleid: wdr-js-path-traversal
  fs.readFile('/data/' + req.query.name, () => {});
  // ruleid: wdr-js-path-traversal
  res.sendFile(path.join(__dirname, 'files', req.params.name));
  // ok: wdr-js-path-traversal
  res.sendFile(req.params.name, { root: '/srv/files' });
  // ok: wdr-js-path-traversal
  fs.readFile(path.join('/data', path.basename(req.query.name)), () => {});
  const full = path.resolve(ROOT, req.query.name);
  if (!full.startsWith(ROOT + path.sep)) {
    return res.sendStatus(403);
  }
  // ok: wdr-js-path-traversal
  fs.createReadStream(full).pipe(res);
});

app.get('/fetch', async (req, res) => {
  // ruleid: wdr-js-ssrf
  await axios.get(req.query.url);
  // ruleid: wdr-js-ssrf
  await fetch(`https://${req.query.host}/status`);
  // ruleid: wdr-js-ssrf
  await axios({ method: 'get', url: req.body.url });
  // ok: wdr-js-ssrf
  await fetch(`https://api.example.com/users/${req.params.id}`);
  // ok: wdr-js-ssrf
  await fetch(`${process.env.API_URL}/users/${req.params.id}`);
  // ok: wdr-js-ssrf
  await axios.post('https://api.example.com/items', req.body);
  // ok: wdr-js-ssrf
  await fetch(TARGETS[req.query.target]);
});

app.get('/hello', (req, res) => {
  // ruleid: wdr-js-xss-response
  res.send('<h1>Hello ' + req.query.name + '</h1>');
  const page = `<p>${req.params.q}</p>`;
  // ruleid: wdr-js-xss-response
  res.status(200).send(page);
  // ok: wdr-js-xss-response
  res.send('<h1>Hello ' + escapeHtml(req.query.name) + '</h1>');
  // ok: wdr-js-xss-response
  res.json({ name: req.query.name });
  // ok: wdr-js-xss-response
  res.send({ name: req.query.name });
});

app.get('/go', (req, res) => {
  // ruleid: wdr-js-open-redirect
  res.redirect(req.query.next);
  // ruleid: wdr-js-open-redirect
  res.redirect(302, req.query.next);
  // ok: wdr-js-open-redirect
  res.redirect('/users/' + req.params.id);
  // ok: wdr-js-open-redirect
  res.redirect(`https://example.com/u/${req.params.id}`);
  // ok: wdr-js-open-redirect
  res.redirect('/login?next=' + encodeURIComponent(req.originalUrl));
  // ruleid: wdr-js-open-redirect
  res.redirect('/' + req.query.next);
});

app.post('/calc', (req, res) => {
  // ruleid: wdr-js-code-injection
  eval(req.body.expr);
  // ruleid: wdr-js-code-injection
  const f = new Function('x', req.body.code);
  // ruleid: wdr-js-code-injection
  vm.runInNewContext(req.body.code, {});
  // ok: wdr-js-code-injection
  const data = JSON.parse(req.body.expr);
  // ok: wdr-js-code-injection
  eval('1 + 1');
});

app.post('/login', async (req, res) => {
  // ruleid: wdr-js-nosql-injection
  await User.findOne({ email: req.body.email, password: req.body.password });
  // ruleid: wdr-js-nosql-injection
  await User.find(req.query);
  // ok: wdr-js-nosql-injection
  await User.findOne({ email: String(req.body.email) });
  // ok: wdr-js-nosql-injection
  await User.findOne({ email: { $eq: req.body.email } });
  // ok: wdr-js-nosql-injection
  await User.findOne({ where: { email: req.body.email } });
  // ok: wdr-js-nosql-injection
  await User.updateOne({ _id: session.userId }, { name: req.body.name });
  // ok: wdr-js-nosql-injection
  const hit = items.find((i) => i.id === req.body.id);
  // ok: wdr-js-nosql-injection
  await service.deleteMany(req.body);
  // ok: wdr-js-nosql-injection
  await this.userService.findOne({ email: req.body.email });
  // ruleid: wdr-js-nosql-injection
  await db.collection('users').deleteMany(req.body);
});

app.post('/tpl', (req, res) => {
  // ruleid: wdr-js-template-injection
  ejs.render(req.body.template, {});
  // ruleid: wdr-js-template-injection
  Handlebars.compile('<p>' + req.body.t + '</p>');
  // ok: wdr-js-template-injection
  ejs.render('<p><%= name %></p>', { name: req.body.name });
});

app.post('/set', (req, res) => {
  const { section, key, value } = req.body;
  // ruleid: wdr-js-prototype-pollution
  settings[section][key] = value;
  // ruleid: wdr-js-prototype-pollution
  _.set(settings, req.body.path, value);
  // ok: wdr-js-prototype-pollution
  settings.user[key] = value;
  // ok: wdr-js-prototype-pollution
  _.set(settings, 'user.name', value);
  if (section === '__proto__' || section === 'constructor') {
    return res.sendStatus(400);
  }
  // ok: wdr-js-prototype-pollution
  settings[section][key] = value;
});

app.post('/load', (req, res) => {
  // ruleid: wdr-js-unsafe-deserialization
  serialize.unserialize(req.cookies.profile);
  // ruleid: wdr-js-unsafe-deserialization
  yaml.load(req.body.doc, { schema: yaml.DEFAULT_FULL_SCHEMA });
  // ok: wdr-js-unsafe-deserialization
  yaml.load(req.body.doc);
  // ok: wdr-js-unsafe-deserialization
  JSON.parse(req.cookies.profile);
});

stream.on('entry', (entry) => {
  // ruleid: wdr-js-zip-slip
  entry.pipe(fs.createWriteStream(path.join(dest, entry.path)));
});
stream.on('entry', (entry) => {
  const target = path.resolve(dest, entry.path);
  if (!target.startsWith(dest + path.sep)) {
    return;
  }
  // ok: wdr-js-zip-slip
  entry.pipe(fs.createWriteStream(target));
});

function currentUser(req) {
  // ruleid: wdr-js-jwt-decode-without-verify
  return jwt.decode(req.headers.authorization.split(' ')[1]);
}
function verifiedUser(req) {
  const token = req.cookies.token;
  // ok: wdr-js-jwt-decode-without-verify
  const head = jwt.decode(token, { complete: true });
  jwt.verify(token, KEY, { algorithms: ['RS256'] });
  // ok: wdr-js-jwt-decode-without-verify
  return jwt.decode(token);
}

app.get('/regressions', async (req, res) => {
  // ok: wdr-js-sql-injection
  await pool.query(sql`SELECT * FROM users WHERE id = ${req.query.id}`);
  // ok: wdr-js-sql-injection
  await createUser.execute(req.query.name);
  const file = await File.findById(req.params.id);
  // ok: wdr-js-path-traversal
  res.sendFile(file.path);
  // ok: wdr-js-xss-response
  res.send(file);
  // ok: wdr-js-ssrf
  await fetch(`${this.baseUrl}/users/${req.params.id}`);
  // ok: wdr-js-ssrf
  await fetch(apiBase + '/users/' + req.params.id);
  // ok: wdr-js-nosql-injection
  list.find(req.query.id);
});

app.get('/bio/:id', (req, res) => {
  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(req.params.id);
  // ruleid: wdr-js-markdown-xss
  res.send(`<h1>Bio</h1>${marked.parse(user.bio)}`);
  const html = marked.parse(user.bio);
  // ruleid: wdr-js-markdown-xss
  res.type('html').send(page(html));
  // ok: wdr-js-markdown-xss
  res.send(DOMPurify.sanitize(html));
  // ok: wdr-js-markdown-xss
  res.send(sanitizeHtml(marked.parse(user.bio)));
  // ok: wdr-js-markdown-xss
  res.send(marked.parse(fs.readFileSync('about.md', 'utf8')));
  // ok: wdr-js-markdown-xss
  res.json(user.bio);
});

function deepMerge(target, source) {
  for (const key in source) {
    if (typeof source[key] === 'object' && target[key]) {
      // ruleid: wdr-js-merge-prototype-pollution
      deepMerge(target[key], source[key]);
    } else target[key] = source[key];
  }
  return target;
}

function ownMerge(target, source) {
  for (const key in source) {
    if (!Object.hasOwn(source, key)) continue; // no help: JSON.parse makes every key an own key
    if (typeof source[key] === 'object') {
      // ruleid: wdr-js-merge-prototype-pollution
      ownMerge(target[key], source[key]);
    } else target[key] = source[key];
  }
}

function safeMerge(target, source) {
  for (const key of Object.keys(source)) {
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') continue;
    if (isObject(source[key]) && isObject(target[key])) {
      // ok: wdr-js-merge-prototype-pollution
      safeMerge(target[key], source[key]);
    } else target[key] = source[key];
  }
  return target;
}

function setMerge(target, source) {
  for (const [key, value] of Object.entries(source)) {
    if (BLOCKED_KEYS.has(key)) continue;
    if (isObject(value) && Object.hasOwn(target, key)) {
      // ok: wdr-js-merge-prototype-pollution
      setMerge(target[key], value);
    } else target[key] = value;
  }
}

function configMerge(target, source) {
  for (const key in source) {
    // ok: wdr-js-merge-prototype-pollution
    if (isObject(source[key])) configMerge(target[key], source[key]);
    else target[key] = source[key];
  }
}
configMerge(defaults, JSON.parse(fs.readFileSync('config.json', 'utf8')));

app.patch('/settings', (req, res) => {
  deepMerge(settings, req.body);
  ownMerge(settings, req.body);
  safeMerge(settings, req.body);
  setMerge(settings, req.body);
  res.json(settings);
});

function checkedMerge(target, source) {
  for (const key of Object.keys(source)) {
    // ok: wdr-js-merge-prototype-pollution
    if (isObject(source[key])) checkedMerge(target[key], source[key]);
    else target[key] = source[key];
  }
}

app.patch('/checked', (req, res) => {
  const patch = req.body;
  if (hasUnsafeKey(patch)) { return res.sendStatus(400); }
  checkedMerge(settings, patch);
  res.json(settings);
});

app.patch('/checked-in-one-line', (req, res) => {
  if (hasUnsafeKey(req.body)) return res.sendStatus(400);
  checkedMerge(settings, req.body);
  res.json(settings);
});

app.get('/sorted', (req, res) => {
  const { sort, dir } = req.query;
  if (!COLUMNS.includes(sort)) return res.sendStatus(400);
  // ok: wdr-js-sql-injection
  db.query(`SELECT * FROM t ORDER BY ${sort}`);
  if (!DIRECTIONS.has(dir)) throw new Error('bad dir');
  // ok: wdr-js-sql-injection
  db.query(`SELECT * FROM t ORDER BY ${sort} ${dir}`);
  // ruleid: wdr-js-sql-injection
  db.query(`SELECT * FROM t WHERE a = '${req.query.q}' ORDER BY ${sort}`);
});

function safeNext(next) {
  if (typeof next !== 'string' || !next.startsWith('/') || next.startsWith('//') || next.startsWith('/\\')) return '/';
  return next;
}

function regexNext(next) {
  if (typeof next !== 'string' || !/^\/(?![/\\])/.test(next)) return '/';
  return next;
}

// Browsers read /\evil.example as //evil.example.
function weakNext(next) {
  if (typeof next !== 'string' || !next.startsWith('/') || next.startsWith('//')) return '/';
  return next;
}

app.post('/login', (req, res) => {
  // ok: wdr-js-open-redirect
  res.redirect(303, safeNext(req.body.next));
  // ok: wdr-js-open-redirect
  res.redirect(303, regexNext(req.body.next));
  // ruleid: wdr-js-open-redirect
  res.redirect(303, weakNext(req.body.next));
  const { next } = req.body;
  if (next.startsWith('/') && !next.startsWith('//') && !next.includes('\\')) {
    // ok: wdr-js-open-redirect
    return res.redirect(next);
  }
  // ruleid: wdr-js-open-redirect
  res.redirect(next);
});

app.get('/export', (req, res) => {
  const { sort } = req.query;
  const columns = req.query.columns.split(',');
  // ruleid: wdr-js-sql-injection
  db.query(`SELECT ${columns.join(', ')} FROM t`);
  const unknown = [...columns, sort].find((c) => !COLUMNS.includes(c));
  // Known gap: a query placed here, after the search but before the check, is not reported.
  if (unknown !== undefined) return res.status(400).json({ error: `unknown column ${unknown}` });
  // ok: wdr-js-sql-injection
  db.query(`SELECT ${columns.join(', ')} FROM t ORDER BY ${sort}`);
  const more = req.query.more.split(',');
  if (!more.every((c) => COLUMNS.includes(c))) return res.sendStatus(400);
  // ok: wdr-js-sql-injection
  db.query(`SELECT ${more.join(', ')} FROM t`);
  const some = req.query.some.split(',');
  if (!some.some((c) => COLUMNS.includes(c))) return res.sendStatus(400);
  // ruleid: wdr-js-sql-injection
  db.query(`SELECT ${some.join(', ')} FROM t`);
});

app.get('/optional-list', (req, res) => {
  let cols = COLUMNS;
  if (req.query.cols !== undefined) {
    cols = req.query.cols.split(',');
    // Known gap: a query placed here, before the check, is not reported.
    if (cols.length === 0 || !cols.every((c) => COLUMNS.includes(c))) {
      return res.sendStatus(400);
    }
  }
  // ok: wdr-js-sql-injection
  db.query(`SELECT ${cols.map(quote).join(', ')} FROM t`);
});

app.get('/optional-list-unchecked', (req, res) => {
  let cols = COLUMNS;
  if (req.query.cols !== undefined) {
    cols = req.query.cols.split(',');
    if (cols.length === 0) return res.sendStatus(400);
  }
  // ruleid: wdr-js-sql-injection
  db.query(`SELECT ${cols.join(', ')} FROM t`);
});

app.get('/one-line', (req, res) => {
  const file = path.resolve(ROOT, req.query.file);
  if (!file.startsWith(ROOT + path.sep)) return res.sendStatus(400);
  // ok: wdr-js-path-traversal
  res.download(file);
});

app.put('/settings/:section/:key', (req, res) => {
  const { section, key } = req.params;
  if (ALLOWED_LATER.has(section)) return res.sendStatus(204);
  // ruleid: wdr-js-prototype-pollution
  settings[section][key] = req.body.value;
  if (UNSAFE_KEYS.has(section) || UNSAFE_KEYS.has(key)) return res.sendStatus(400);
  // ok: wdr-js-prototype-pollution
  settings[section][key] = req.body.value;
});

app.get('/pinned', async (req, res) => {
  // ok: wdr-js-ssrf
  await fetch(req.query.url, { dispatcher: pinned });
  // ruleid: wdr-js-ssrf
  await fetch(req.query.url, { redirect: 'manual' });
});

// ruleid: wdr-js-markdown-unsafe-links
const forgetsLinks = new Marked({ renderer: { html: ({ text }) => escapeHtml(text) } });
// ruleid: wdr-js-markdown-unsafe-links
const readsScheme = new Marked({
  renderer: { html: (token) => escapeHtml(token.text) },
  walkTokens(token) {
    const scheme = (token.href || '').match(/^([a-z][a-z0-9+.-]*):/i);
    if (scheme && !['http', 'https'].includes(scheme[1])) token.href = '#';
  },
});
// ok: wdr-js-markdown-unsafe-links
const checksStart = new Marked({
  renderer: { html: (token) => escapeHtml(token.text) },
  walkTokens(token) {
    if (token.href && !/^(https?:|mailto:|\/(?!\/)|#)/i.test(token.href)) token.href = '#';
  },
});
// ok: wdr-js-markdown-unsafe-links
const trusted = new Marked({ gfm: true });

app.get('/helper-check', (req, res) => {
  const next = req.query.next;
  if (next && isSafeRedirect(next)) {
    // ok: wdr-js-open-redirect
    return res.redirect(next);
  }
  if (logVisit(next)) {
    // ruleid: wdr-js-open-redirect
    return res.redirect(next);
  }
  if (!isLocalUrl(next)) return res.redirect('/');
  // ok: wdr-js-open-redirect
  res.redirect(next);
});

app.post('/maybe-body', async (req, res) => {
  const raw = req.body && req.body.url;
  if (typeof raw !== 'string') return res.sendStatus(400);
  // ruleid: wdr-js-ssrf
  await fetch(new URL(raw));
  const same = req.body.url === 'x';
  // ok: wdr-js-ssrf
  await fetch(same);
});

function safeBack(back) {
  if (typeof back !== 'string' || !back.startsWith('/')) return '/';
  if (back.startsWith('//') || back.includes('\\')) return '/';
  return back;
}
function forgetsBackslash(back) {
  if (typeof back !== 'string' || !back.startsWith('/')) return '/';
  if (back.startsWith('//')) return '/';
  return back;
}
app.get('/two-checks', (req, res) => {
  // ok: wdr-js-open-redirect
  if (req.query.a) return res.redirect(303, safeBack(req.query.next));
  // ok: wdr-js-open-redirect
  if (req.query.b) return res.redirect(typeof req.query.next === 'string' && SAFE_BACK.test(req.query.next) ? req.query.next : '/');
  // ruleid: wdr-js-open-redirect
  res.redirect(forgetsBackslash(req.query.next));
});

// ruleid: wdr-js-markdown-unsafe-links
const refusesKnownSchemes = new Marked({
  renderer: {
    html: ({ text }) => escapeHtml(text),
    link({ href, text }) {
      if (/^\s*(javascript|vbscript|data):/i.test(href)) return text;
      return `<a href="${escapeHtml(href)}">${text}</a>`;
    },
  },
});

function safeNext(next) {
  if (typeof next !== 'string' || !next.startsWith('/') || /^\/[\/\\]/.test(next)) return '/';
  return next;
}
app.get('/regex-check', (req, res) => {
  // ok: wdr-js-open-redirect
  res.redirect(303, safeNext(req.query.next));
});

app.patch('/row', (req, res) => {
  const keys = Object.keys(req.body);
  const bad = keys.filter((k) => !COLUMNS.has(k) || READ_ONLY.has(k));
  if (bad.length) return res.sendStatus(400);
  // ok: wdr-js-sql-injection
  db.query(`UPDATE t SET ${keys.map((k) => `${k} = ?`).join(', ')}`);
  const entries = Object.entries(req.body.more);
  for (const [name, value] of entries) {
    if (!COLUMNS.includes(name) || READ_ONLY.has(name)) {
      return res.status(400).json({ error: name });
    }
  }
  // ok: wdr-js-sql-injection
  db.query(`UPDATE t SET ${entries.map(([name]) => `${name} = ?`).join(', ')}`);
  const other = Object.keys(req.body.other);
  for (const name of other) {
    if (name.length > 20) return res.sendStatus(400);
  }
  // ruleid: wdr-js-sql-injection
  db.query(`UPDATE t SET ${other.map((k) => `${k} = ?`).join(', ')}`);
});

function insideOrNull(rel) {
  const full = path.resolve(ROOT, rel);
  return full.startsWith(ROOT + path.sep) ? full : null;
}
function relativeOrNull(rel) {
  const full = path.resolve(ROOT, rel);
  const inside = path.relative(ROOT, full);
  if (!inside || inside.startsWith('..') || path.isAbsolute(inside)) return null;
  return full;
}
app.post('/copy', (req, res) => {
  // ok: wdr-js-path-traversal
  fs.readFileSync(insideOrNull(req.body.from));
  // ok: wdr-js-path-traversal
  fs.readFileSync(relativeOrNull(req.body.from));
  // ruleid: wdr-js-path-traversal
  fs.readFileSync(path.resolve(ROOT, req.body.from));
});
app.get('/kept-result', (req, res) => {
  const { to } = req.query;
  const safe = typeof to === 'string' && /^\/(?![/\\])/.test(to);
  // ok: wdr-js-open-redirect
  if (req.query.a) return res.redirect(safe ? to : '/');
  const weak = typeof to === 'string' && /^\//.test(to);
  // ruleid: wdr-js-open-redirect
  res.redirect(weak ? to : '/');
});
