// Dev-only stand-in for `wardori serve`. All data is invented; CVE ids and packages are real.
//   node mock/server.mjs            API on 127.0.0.1:5199, plus the built dashboard with the production CSP
// Sign in with admin@, member@, viewer@, developer@ or newcomer@example.com and any password but "wrong".
// Single sign-on signs in as developer@example.com. MOCK_NO_KEY=1 acts as if WARDORI_SECRET_KEY were missing.
// Tickets: of three issues in a row the tracker creates one, refuses one, and answers nothing for one.
import { readFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { extname, join, normalize } from 'node:path';
import { fileURLToPath } from 'node:url';
import * as db from './data.mjs';

const PORT = Number(process.env.PORT ?? 5199);
const DIST = fileURLToPath(new URL('../../internal/server/dist/', import.meta.url));
const CSP = "default-src 'none'; script-src 'self'; style-src 'self'; style-src-attr 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml', '.woff2': 'font/woff2' };

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}
const fail = (status, message) => {
  throw new HttpError(status, message);
};
const now = () => new Date().toISOString();
const page = (items, q) => {
  const offset = Number(q.get('offset') ?? 0);
  return { total: items.length, items: items.slice(offset, offset + Number(q.get('limit') ?? 50)) };
};
const find = (list, id) => list.find((x) => x.id === Number(id)) ?? fail(404, 'not found');
const scopeOf = (b) => ({ project: b.project ?? null, environment: b.environment ?? null });
const groupOut = (g) => ({ ...g, members: g.members.map((m) => ({ ...m, email: db.users.find((u) => u.id === m.id)?.email ?? '' })) });
const grantOut = (g) => ({ ...g, subjectName: g.subjectType === 'user' ? find(db.users, g.subjectId).email : find(db.groups, g.subjectId).name });

async function handle(req, url, body) {
  const q = url.searchParams;
  const path = url.pathname.slice(4);
  const m = (re) => re.exec(path);
  const is = (method, p) => req.method === method && path === p;
  if (req.method !== 'GET' && req.headers['x-wardori'] !== '1') fail(403, 'missing X-Wardori header');
  if (is('POST', '/login')) {
    const u = db.users.find((x) => x.email === body.email);
    if (!u || body.password === 'wrong') fail(401, 'Wrong email or password.');
    return { cookie: `mock=${u.id}; Path=/; HttpOnly; SameSite=Lax`, json: db.me(u) };
  }
  if (is('GET', '/auth-config')) return { json: { sso: db.sso.enabled && db.sso.configured ? { enabled: true, org: 'Acme', label: db.sso.label || null } : { enabled: false, org: null, label: null } } };
  if (is('GET', '/sso/start')) return q.get('org') === 'Acme' ? { status: 302, location: q.get('return') || '/', cookie: 'mock=4; Path=/; HttpOnly; SameSite=Lax' } : { status: 303, location: '/login?sso_error=unavailable' };
  const user = db.users.find((u) => String(u.id) === /(?:^|; )mock=(\d+)/.exec(req.headers.cookie ?? '')?.[1]) ?? fail(401, 'not signed in');
  const need = (role, have = user.role) => db.atLeast(have, role) || fail(403, 'your role does not allow this');
  const needFlag = (flag) => db.features[flag] || fail(409, 'this feature is turned off');
  const env = q.get('environment');
  const audit = (action, target, detail = '') => db.audit.unshift({ at: now(), actor: user.email, action, target, detail });
  if (is('POST', '/logout')) return { cookie: 'mock=; Path=/; Max-Age=0' };
  if (is('GET', '/me')) return { json: db.me(user) };
  if (is('GET', '/overview')) return { json: db.overview(user, env) };
  if (is('GET', '/environments')) return { json: db.environments.map((name) => ({ name, projects: db.projects.filter((p) => p.environment === name).length })) };
  if (is('GET', '/upgrades')) {
    needFlag('upgrades');
    return { json: db.upgrades(user, env, q) };
  }
  if (is('GET', '/projects')) {
    if (url.searchParams.get('stale')) needFlag('staleProjects');
    return { json: db.visible(user, env).map(db.withCounts).filter((p) => p.stale || !url.searchParams.get('stale')) };
  }
  if (is('POST', '/me/password')) return body.current === 'wrong' ? fail(403, 'the current password is wrong') : { status: 204 };
  if (is('POST', '/projects')) {
    need('member', db.access(user, body.name, body.environment).role);
    if (db.projects.some((p) => p.name === body.name && p.environment === body.environment)) fail(409, 'a project with this name already exists in this environment');
    const p = { id: Math.max(...db.projects.map((x) => x.id)) + 1, targetType: 'directory', lastScanAt: null, lastScanStatus: '', ...body };
    db.projects.push(p);
    audit('project.create', p.name);
    return { status: 201, json: db.withCounts({ ...p, role: 'member' }) };
  }
  let r;
  if ((r = m(/^\/projects\/(\d+)(\/\w+)?$/))) {
    const p = find(db.projects, r[1]);
    const { role } = db.access(user, p.name, p.environment);
    if (role === 'none') fail(404, 'not found');
    if (!r[2] && req.method === 'GET') return { json: db.withCounts({ ...p, role }) };
    if (!r[2] && req.method === 'PATCH') {
      const next = { ...p, ...body };
      need('member', role);
      need('member', db.access(user, next.name, next.environment).role);
      if (db.projects.some((x) => x !== p && x.name === next.name && x.environment === next.environment)) fail(409, 'a project with this name already exists in this environment');
      if (body.githubIssues !== undefined) need('member');
      Object.assign(p, body);
      audit('project.update', p.name, p.environment);
      return { json: db.withCounts({ ...p, role }) };
    }
    if (!r[2] && req.method === 'DELETE') {
      need('member', role);
      db.projects.splice(db.projects.indexOf(p), 1);
      audit('project.delete', p.name);
      return { status: 204 };
    }
    const scans = (db.scans[p.id] ??= []);
    if (r[2] === '/scans') return { json: scans };
    if (r[2] === '/owners') {
      need('member', role);
      needFlag('riskOwner');
      return { json: db.ownersOf(p) };
    }
    if (r[2] === '/packages') {
      needFlag('packages');
      const s = (q.get('q') ?? '').toLowerCase();
      return { json: page((db.packages[p.id] ?? []).filter((x) => x.name.toLowerCase().includes(s)), q) };
    }
    if (r[2] === '/scan' && req.method === 'POST') {
      need('developer', role);
      needFlag('manualScan');
      if (!p.repoUrl) fail(409, 'This project has no repository URL.');
      const s = { id: Date.now(), status: 'queued', trigger: 'manual', branch: p.branch, commit: '', error: '', createdAt: now(), finishedAt: null, counts: {}, scanners: [] };
      scans.unshift(s);
      setTimeout(() => (s.status = 'running'), 3000);
      setTimeout(() => Object.assign(s, { status: 'done', finishedAt: now(), commit: '5be0c7f21d', counts: db.withCounts(p).open, scanners: db.runs() }), 11000);
      return { status: 202, json: { scanId: s.id } };
    }
  }
  if (is('GET', '/report')) {
    needFlag('export');
    return { file: 'wardori-report-2026-12-29.html', body: `<h1>Wardori report, ${q.get('days')} days</h1>` };
  }
  if (is('GET', '/findings/export')) {
    needFlag('export');
    if (q.get('q') === 'toomany') fail(413, 'too many issues for one file, narrow the filters');
    const rows = db.query(q, new Set(db.visible(user, env).map((p) => p.id)));
    return { file: `wardori-issues-2026-12-28.${q.get('format')}`, body: ['ID,Title', ...rows.map((f) => `${f.id},"${f.title.replaceAll('"', '""')}"`)].join('\r\n') };
  }
  if (is('GET', '/findings')) {
    if (q.get('overdue') === '1') needFlag('sla');
    if (q.get('expiring') || q.get('sort') === 'expiry') needFlag('riskOwner');
    const out = page(db.query(q, new Set(db.visible(user, env).map((p) => p.id))), q);
    return { json: { ...out, items: out.items.map((f) => db.issueFor(user, f)) } };
  }
  if ((r = m(/^\/findings\/(\d+)\/ticket$/))) {
    const f = find(db.findings, r[1]);
    if (!db.issueFor(user, f).canTriage) fail(403, 'your role does not allow this');
    needFlag('tickets');
    const site = { jira: `${db.jira.site}/browse/${db.jira.projectKey}-`, github: `https://github.com/acme/${f.projectName}/issues/`, gitlab: `${db.trackers.gitlab.site}/${db.trackers.gitlab.project}/-/issues/`, redmine: `${db.trackers.redmine.site}/issues/`, webhook: db.trackers.webhook.project };
    const name = { jira: 'Jira', github: 'GitHub', gitlab: 'GitLab', redmine: 'Redmine', webhook: 'the webhook' }[body.target];
    const done = (url) => {
      Object.assign(f.ticket, { status: 'done', url, linkBase: url ? undefined : site.webhook });
      f.history.unshift({ at: now(), actor: user.email, action: 'ticket', note: url || 'webhook' });
      return { json: f.ticket };
    };
    if (req.method === 'PUT') return body.url.startsWith(site[f.ticket.target]) ? done(body.url) : fail(400, `the link must start with ${site[f.ticket.target]} and lead to the ticket`);
    if (!db.ticketTargets(user, f).includes(body.target)) fail(409, 'this issue already has a ticket');
    await new Promise((ok) => setTimeout(ok, 400));
    if (f.id % 3 === 1 && !f.ticket && !body.retry) {
      f.ticket = { target: body.target, status: 'unknown', url: '', linkBase: site[body.target], createdBy: user.email, createdAt: now() };
      fail(502, `${name} did not confirm the ticket, which may exist; look there before you create it again`);
    }
    if (f.id % 3 === 2) fail(502, `${name} refused the ticket (status 401); check the token, what it may access, and the project`);
    f.ticket = { target: body.target, createdBy: user.email, createdAt: now() };
    return done(body.target === 'webhook' && !body.retry ? '' : `${site[body.target]}${f.id}`); // a webhook gives a link the second time
  }
  if ((r = m(/^\/findings\/(\d+)\/suggestion$/)) && req.method === 'POST') {
    const f = find(db.findings, r[1]);
    if (!db.issueFor(user, f).canTriage) fail(403, 'your role does not allow this');
    needFlag('aiTriage');
    if (!db.canSuggest(user, f)) fail(409, 'an administrator has to set up AI triage first');
    if (db.ai.usedToday >= db.ai.dailyLimit) fail(429, 'your organisation has asked AI as often as it may today; an administrator can raise the limit');
    db.ai.usedToday++;
    await new Promise((ok) => setTimeout(ok, 1200));
    if (f.id % 5 === 4) fail(502, 'the AI gave no usable answer; ask again');
    f.suggestion = {
      verdict: ['likely_real', 'likely_not_a_problem', 'unclear'][f.id % 3], model: db.ai.model, createdBy: user.email, createdAt: now(), outdated: false,
      reason: 'The code shown builds the call from a value that comes from the request, and nothing in these lines checks it. The rest of the function is not visible here.',
      checks: ['Whether the caller validates the value before this line', 'Whether this route can be reached without signing in'],
    };
    return { json: f.suggestion };
  }
  if ((r = m(/^\/findings\/(\d+)$/))) {
    const f = find(db.findings, r[1]);
    if (!db.visible(user).some((p) => p.id === f.projectId)) fail(404, 'not found');
    if (req.method === 'PATCH') {
      if (!db.issueFor(user, f).canTriage) fail(403, 'your role does not allow this');
      const ignore = body.status === 'ignored';
      if (ignore) needFlag('ignoreIssues');
      if (ignore && !body.reason?.trim()) fail(400, 'A reason is required.');
      if (f.status === 'ignored' && f.ignoredBy === 'policy') fail(409, "this finding is ignored by the project's policy file; change it there");
      Object.assign(f, { ownerId: ignore && db.features.riskOwner ? (body.owner ?? user.id) : undefined, ignoredBy: undefined, status: body.status, ignored: ignore, ignoreReason: ignore ? body.reason : '', ignoreUntil: ignore ? body.until : null });
      f.history.unshift({ at: now(), actor: user.email, action: ignore ? 'ignored' : 'reopened', note: body.reason ?? '' });
      audit(ignore ? 'finding.ignore' : 'finding.reopen', `${f.ruleId} in ${f.projectName}`, body.reason);
    }
    return { json: { ...db.issueFor(user, f), ticketTargets: db.ticketTargets(user, f), suggestion: (db.features.aiTriage && f.suggestion) || null, canSuggest: db.canSuggest(user, f) } };
  }
  need('admin');
  const featureSettings = () => ({ ...db.features, slackConfigured: !process.env.MOCK_NO_SLACK });
  if (is('GET', '/features')) return { json: featureSettings() };
  if (is('PATCH', '/features')) {
    const next = { ...db.features, ...(body.sla === false && { slaSlack: false }), ...body };
    if (next.slaSlack && !next.sla) fail(409, 'the Slack message needs fix deadlines to be on');
    if (next.slaSlack && process.env.MOCK_NO_SLACK) fail(409, 'the Slack message needs WARDORI_SLACK_WEBHOOK to be set on the server');
    if (next.weeklyReport && !db.features.weeklyReport && process.env.MOCK_NO_SLACK) fail(409, 'the weekly report needs WARDORI_SLACK_WEBHOOK to be set on the server');
    if (!['scanDependencies', 'scanCode', 'scanSecrets', 'scanConfig', 'scanLicenses'].some((k) => next[k])) fail(409, 'scans must look for at least one kind of issue; to stop scanning, turn off the flags that start scans');
    Object.assign(db.features, next);
    audit('features.update', '', JSON.stringify(body));
    return { json: featureSettings() };
  }
  if (is('GET', '/stale-projects')) return { json: db.stale };
  if (is('PUT', '/stale-projects')) return { json: Object.assign(db.stale, body) };
  if (is('GET', '/report-schedule')) return { json: db.schedule };
  if (is('PUT', '/report-schedule')) return { json: Object.assign(db.schedule, body) };
  if (is('POST', '/report-schedule/test')) {
    needFlag('weeklyReport');
    return { status: 204 };
  }
  if (is('GET', '/automation/rules')) {
    needFlag('automation');
    return { json: db.automationRules };
  }
  if (is('POST', '/automation/rules/preview')) {
    needFlag('automation');
    const open = db.findings.filter((f) => f.status === 'open');
    return { json: { matches: open.length, examples: open.slice(0, 5).map(({ id, title, projectName }) => ({ id, title, projectName })) } };
  }
  if (is('POST', '/automation/rules')) {
    needFlag('automation');
    if (body.action?.type === 'ticket') needFlag('tickets');
    if (body.action?.type === 'ignore') needFlag('ignoreIssues');
    const next = { id: Math.max(0, ...db.automationRules.map((x) => x.id)) + 1, name: body.name, enabled: body.enabled ?? true, action: body.action, conditions: body.conditions, createdAt: now(), createdBy: user.email, ignoring: 0, waiting: 0, lastError: '', lastErrorAt: null };
    db.automationRules.push(next);
    audit('automation.create', next.name);
    return { status: 201, json: next };
  }
  if ((r = m(/^\/automation\/rules\/(\d+)$/))) {
    needFlag('automation');
    const rule = find(db.automationRules, r[1]);
    if (req.method === 'PUT') {
      if (body.action?.type === 'ticket') needFlag('tickets');
      if (body.action?.type === 'ignore') needFlag('ignoreIssues');
      Object.assign(rule, { name: body.name, enabled: Boolean(body.enabled), action: body.action, conditions: body.conditions });
      audit('automation.update', rule.name);
      return { json: rule };
    }
    if (req.method === 'DELETE') {
      db.automationRules.splice(db.automationRules.indexOf(rule), 1);
      audit('automation.delete', rule.name);
      return { status: 204 };
    }
  }
  if (is('GET', '/sla')) return { json: db.slaDays };
  if (is('PUT', '/sla')) {
    Object.assign(db.slaDays, body);
    audit('sla.update', '', JSON.stringify(body));
    return { json: db.slaDays };
  }
  if (is('GET', '/tokens')) return { json: db.tokens };
  if (is('POST', '/tokens')) {
    const token = `wdr_${'mock'.repeat(10)}`;
    const t = { id: Date.now(), name: body.name, prefix: token.slice(0, 10), createdAt: now(), lastUsedAt: null, ...scopeOf(body), expiresAt: body.expiresInDays ? new Date(Date.now() + body.expiresInDays * 86_400_000).toISOString() : null };
    db.tokens.unshift(t);
    audit('token.create', t.name);
    return { status: 201, json: { ...t, token } };
  }
  if (is('GET', '/users')) return { json: db.users };
  if (is('POST', '/users')) {
    if (db.users.some((u) => u.email === body.email)) fail(409, 'This email already has an account.');
    const u = { id: Date.now(), email: body.email, role: body.role, org: 'Acme', hasPassword: true, sso: false };
    db.users.push(u);
    audit('user.create', u.email, u.role);
    return { status: 201, json: u };
  }
  if ((r = m(/^\/users\/(\d+)\/access$/))) {
    const u = find(db.users, r[1]);
    return { json: { orgRole: u.role, projects: db.visible(u).map((p) => ({ id: p.id, name: p.name, environment: p.environment, ...db.access(u, p.name, p.environment) })) } };
  }
  if ((r = m(/^\/users\/(\d+)$/)) && req.method === 'PATCH') {
    const u = Object.assign(find(db.users, r[1]), { role: body.role });
    audit('user.role', u.email, u.role);
    return { json: u };
  }
  if (is('GET', '/groups')) return { json: db.groups.map(groupOut) };
  if (is('POST', '/groups') || ((r = m(/^\/groups\/(\d+)$/)) && req.method === 'PUT')) {
    const g = r ? find(db.groups, r[1]) : { id: Date.now(), members: [] };
    if (db.groups.some((x) => x !== g && x.name === body.name)) fail(409, 'a group with this name already exists');
    Object.assign(g, { name: body.name, externalName: body.externalName, members: [...g.members.filter((x) => x.via === 'sso'), ...body.memberIds.map((id) => ({ id, via: 'manual' }))] });
    if (!r) db.groups.push(g);
    audit(r ? 'group.update' : 'group.create', g.name);
    return { status: r ? 200 : 201, json: groupOut(g) };
  }
  if (is('GET', '/grants')) return { json: db.grants.map(grantOut) };
  if (is('POST', '/grants')) {
    const g = { id: Date.now(), subjectType: body.subjectType, subjectId: body.subjectId, role: body.role, ...scopeOf(body), createdAt: now(), createdBy: user.email };
    db.grants.push(g);
    audit('grant.create', grantOut(g).subjectName, `${g.role} on ${g.project ?? 'all'} in ${g.environment ?? 'all'}`);
    return { status: 201, json: grantOut(g) };
  }
  if (is('POST', '/environments')) {
    if (db.environments.includes(body.name)) fail(409, 'this environment already exists');
    db.environments.push(body.name);
    return { status: 201, json: { name: body.name, projects: 0 } };
  }
  if ((r = m(/^\/environments\/([\w-]+)$/)) && req.method === 'DELETE') {
    if ([...db.projects, ...db.grants, ...db.tokens].some((x) => x.environment === r[1])) fail(409, 'this environment is used by a project, a grant or an API token');
    db.environments.splice(db.environments.indexOf(r[1]), 1);
    return { status: 204 };
  }
  if (is('GET', '/ai')) return { json: db.ai };
  if (is('PUT', '/ai')) {
    if (!body.key && !db.ai.keySet) fail(400, 'key is required');
    if (body.key === 'wrong') fail(400, 'Anthropic refused the key');
    return { json: Object.assign(db.ai, { configured: true, keySet: true, model: body.model, dailyLimit: body.dailyLimit }) };
  }
  if (is('DELETE', '/ai')) {
    Object.assign(db.ai, { configured: false, keySet: false, model: 'claude-opus-5-6', dailyLimit: 50 });
    return { status: 204 };
  }
  if (is('GET', '/jira')) return { json: db.jira };
  if (is('PUT', '/jira')) {
    const { token, ...rest } = body;
    if (!token && (!db.jira.tokenSet || rest.site !== db.jira.site || rest.email !== db.jira.email)) fail(400, 'token is required');
    return { json: Object.assign(db.jira, rest, { configured: true, tokenSet: true }) };
  }
  if (is('DELETE', '/jira')) {
    Object.assign(db.jira, { configured: false, tokenSet: false, site: '', email: '', projectKey: '', issueType: '' });
    return { status: 204 };
  }
  if ((r = m(/^\/trackers\/(gitlab|redmine|webhook)$/))) {
    const t = db.trackers[r[1]];
    if (req.method === 'PUT') {
      const { token, ...rest } = body;
      if (!token && (!t.tokenSet || rest.site !== t.site)) fail(400, 'token is required');
      Object.assign(t, rest, { configured: true, tokenSet: true });
    }
    if (req.method === 'DELETE') {
      Object.assign(t, { configured: false, tokenSet: false, site: '', project: '' });
      return { status: 204 };
    }
    return { json: t };
  }
  if (is('GET', '/sso')) return { json: db.sso };
  if (is('PUT', '/sso')) {
    const { clientSecret, ...rest } = body;
    if (rest.issuer !== db.sso.issuer && !clientSecret) fail(400, 'a new issuer needs a new client secret');
    if (rest.issuer === 'https://accounts.google.com' && !rest.allowedDomains.length) fail(400, 'allowedDomains is required for Google, which signs in anybody with a Google account');
    if (rest.issuer.includes('invalid')) fail(400, 'the provider could not be read: HTTP 404 from /.well-known/openid-configuration');
    return { json: Object.assign(db.sso, rest, { configured: true, secretSet: true }) };
  }
  if (is('DELETE', '/sso')) {
    Object.assign(db.sso, { configured: false, enabled: false, issuer: '', clientId: '', secretSet: false, label: '', allowedDomains: [], groupsClaim: '', requireSso: false });
    return { status: 204 };
  }
  if ((r = m(/^\/(tokens|users|groups|grants)\/(\d+)$/)) && req.method === 'DELETE') {
    const list = db[r[1]];
    const i = list.findIndex((x) => x.id === Number(r[2]));
    if (i < 0) fail(404, 'not found');
    const [gone] = list.splice(i, 1);
    audit(`${r[1].slice(0, -1)}.delete`, gone.name ?? gone.email ?? '');
    if (r[1] === 'groups') for (const g of db.grants.filter((x) => x.subjectType === 'group' && x.subjectId === gone.id)) db.grants.splice(db.grants.indexOf(g), 1);
    return { status: 204 };
  }
  if (is('GET', '/audit')) return { json: page(db.audit, q) };
  return fail(404, 'not found');
}

async function serveStatic(path) {
  const rel = normalize(path).replace(/^[/.]+/, '');
  for (const file of [rel, 'index.html']) {
    try {
      if (file) return { type: TYPES[extname(file)] ?? 'application/octet-stream', data: await readFile(join(DIST, file)) };
    } catch {
      /* not a file: fall back to the app */
    }
  }
  return null;
}

createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');
  res.setHeader('Content-Security-Policy', CSP);
  if (!url.pathname.startsWith('/api/')) {
    const f = await serveStatic(url.pathname);
    res.writeHead(f ? 200 : 404, { 'Content-Type': f?.type ?? 'text/plain' });
    return res.end(f?.data ?? 'Run npm run build first.');
  }
  let raw = '';
  for await (const chunk of req) raw += chunk;
  let out;
  try {
    out = await handle(req, url, raw ? JSON.parse(raw) : {});
  } catch (e) {
    out = { status: e.status ?? 500, json: { error: e.message } };
  }
  if (out.location) res.setHeader('Location', out.location);
  if (out.cookie) res.setHeader('Set-Cookie', out.cookie);
  if (out.file) {
    res.writeHead(200, { 'Content-Type': 'text/plain', 'Content-Disposition': `attachment; filename="${out.file}"` });
    return res.end(out.body);
  }
  res.writeHead(out.status ?? (out.json === undefined ? 204 : 200), { 'Content-Type': 'application/json' });
  res.end(out.json === undefined ? undefined : JSON.stringify(out.json));
}).listen(PORT, '127.0.0.1', () => console.log(`mock on http://127.0.0.1:${PORT}`));
