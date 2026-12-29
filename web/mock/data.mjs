// Invented data for the mock API. Deterministic, except that dates are relative to today.
const DAY = 86_400_000;
const ago = (days) => new Date(Date.now() - days * DAY).toISOString();
let seed = 7;
const rnd = () => ((seed = (seed * 16807) % 2147483647) - 1) / 2147483646;
const pick = (a) => a[Math.floor(rnd() * a.length)];

// developer@ gets everything from a group grant, newcomer@ has no access at all.
export const users = [
  { id: 1, email: 'admin@example.com', role: 'admin', org: 'Acme', hasPassword: true, sso: false },
  { id: 2, email: 'member@example.com', role: 'member', org: 'Acme', hasPassword: true, sso: true },
  { id: 3, email: 'viewer@example.com', role: 'viewer', org: 'Acme', hasPassword: true, sso: false },
  { id: 4, email: 'developer@example.com', role: 'none', org: 'Acme', hasPassword: false, sso: true },
  { id: 5, email: 'newcomer@example.com', role: 'none', org: 'Acme', hasPassword: true, sso: false },
];
export const environments = ['development', 'staging', 'production'];
export const groups = [
  { id: 1, name: 'backend', externalName: 'eng-backend', members: [{ id: 4, via: 'sso' }] },
  { id: 2, name: 'security', externalName: null, members: [{ id: 3, via: 'manual' }] },
];
export const grants = [
  { id: 1, subjectType: 'group', subjectId: 1, role: 'member', project: null, environment: 'development', createdAt: ago(40), createdBy: 'admin@example.com' },
  { id: 2, subjectType: 'group', subjectId: 1, role: 'viewer', project: 'payments-*', environment: null, createdAt: ago(33), createdBy: 'admin@example.com' },
  { id: 3, subjectType: 'user', subjectId: 4, role: 'developer', project: 'edge-proxy', environment: 'staging', createdAt: ago(12), createdBy: 'admin@example.com' },
  { id: 4, subjectType: 'group', subjectId: 2, role: 'member', project: 'storefront', environment: 'production', createdAt: ago(9), createdBy: 'admin@example.com' },
  { id: 5, subjectType: 'user', subjectId: 3, role: 'member', project: 'mobile-*', environment: null, createdAt: ago(2), createdBy: 'admin@example.com' },
];
export const sso = { configured: true, available: !process.env.MOCK_NO_KEY, enabled: true, issuer: 'https://login.example.com/realms/acme', clientId: 'wardori', secretSet: true, label: 'Acme', allowedDomains: ['example.com'], groupsClaim: 'groups', defaultRole: 'none', requireSso: false, redirectUrl: 'https://wardori.example.com/api/sso/callback/1' };
const tracker = () => ({ configured: false, available: !process.env.MOCK_NO_KEY, tokenSet: false, site: '', project: '' });
export const trackers = { gitlab: tracker(), redmine: tracker(), webhook: tracker() };
export const jira = { configured: false, available: !process.env.MOCK_NO_KEY, tokenSet: false, site: '', email: '', projectKey: '', issueType: '' };
export const tokens = [
  { id: 1, name: 'GitHub Actions, storefront', prefix: 'wdr_8fk2ab', createdAt: ago(64), lastUsedAt: ago(0.08), project: 'storefront', environment: 'production', expiresAt: ago(-26) },
  { id: 2, name: 'GitLab CI, payments', prefix: 'wdr_q0z7mv', createdAt: ago(41), lastUsedAt: ago(1.2), project: 'payments-*', environment: null, expiresAt: null },
  { id: 3, name: 'Laptop, Mai', prefix: 'wdr_1tt9xc', createdAt: ago(100), lastUsedAt: null, project: null, environment: 'development', expiresAt: ago(10) },
];
const gh = (n) => `https://github.com/acme/${n}`;
export const projects = [
  { id: 1, name: 'storefront', environment: 'production', targetType: 'directory', repoUrl: gh('storefront'), branch: 'main', lastScanAt: ago(0.08), lastScanStatus: 'done' },
  { id: 2, name: 'payments-api', environment: 'production', targetType: 'directory', repoUrl: gh('payments-api'), branch: 'main', lastScanAt: ago(1.2), lastScanStatus: 'done' },
  { id: 3, name: 'legacy-billing', environment: 'production', targetType: 'directory', repoUrl: gh('legacy-billing'), branch: 'master', lastScanAt: ago(23), lastScanStatus: 'failed' },
  { id: 4, name: 'edge-proxy', environment: 'staging', targetType: 'directory', repoUrl: gh('edge-proxy'), branch: 'main', lastScanAt: ago(0.4), lastScanStatus: 'done' },
  { id: 5, name: 'registry.acme.dev/web:2.14', environment: 'production', targetType: 'image', repoUrl: '', branch: '', lastScanAt: ago(0.3), lastScanStatus: 'done' },
  { id: 6, name: 'infra-live', environment: 'production', targetType: 'directory', repoUrl: gh('infra-live'), branch: 'main', lastScanAt: ago(2), lastScanStatus: 'done' },
  { id: 7, name: 'docs-site', environment: '', targetType: 'directory', repoUrl: gh('docs-site'), branch: 'main', lastScanAt: ago(3), lastScanStatus: 'done' },
  { id: 8, name: 'payments-api', environment: 'development', targetType: 'directory', repoUrl: gh('payments-api'), branch: 'develop', lastScanAt: ago(0.2), lastScanStatus: 'done' },
];

const nvd = (id) => [`https://nvd.nist.gov/vuln/detail/${id}`];
const sevOf = (c) => (c >= 9 ? 'critical' : c >= 7 ? 'high' : c >= 4 ? 'medium' : 'low');
// project, CVE, title, package, version, fixed, ecosystem, cvss, epss, kev, reach, direct, parent path, file, extra
const V = [
  [3, 'CVE-2021-44228', 'Log4j: remote code execution through JNDI lookups in log messages', 'org.apache.logging.log4j:log4j-core', '2.14.1', '2.17.1', 'maven', 10, 0.975, 1, 'imported', 1, [], 'pom.xml', { cwe: ['CWE-20', 'CWE-400', 'CWE-502', 'CWE-917'], aliases: ['GHSA-jfh8-c2jp-5v3q'], description: 'Apache Log4j2 2.0-beta9 through 2.15.0 (excluding security releases 2.12.2, 2.12.3 and 2.3.1) resolves JNDI lookups found in log messages and parameters. An attacker who controls a logged value can make the server load and run code from an LDAP server they own.\n\nAny input that reaches a logger is enough: a user name, a header, a form field.', refs: ['https://logging.apache.org/log4j/2.x/security.html', 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog', 'javascript:alert(1)'] }],
  [3, 'CVE-2022-22965', 'Spring Framework: remote code execution through data binding (Spring4Shell)', 'org.springframework:spring-beans', '5.3.17', '5.3.18', 'maven', 9.8, 0.97, 1, 'imported', 0, ['org.springframework:spring-webmvc@5.3.17'], 'pom.xml', { cwe: ['CWE-94'] }],
  [4, 'CVE-2023-44487', 'HTTP/2: rapid stream reset lets a client exhaust the server', 'golang.org/x/net', '0.15.0', '0.17.0', 'go', 7.5, 0.94, 1, 'called', 1, [], 'go.mod', { cwe: ['CWE-400'], aliases: ['GHSA-qppj-fm5r-hxr3', 'GO-2023-2102'] }],
  [5, 'CVE-2023-4863', 'libwebp: heap buffer overflow in the lossless decoder', 'libwebp7', '1.2.4-0.2', '1.2.4-0.2+deb12u1', 'deb', 8.8, 0.92, 1, 'unknown', 0, [], '', { cwe: ['CWE-787'] }],
  [2, 'CVE-2020-14343', 'PyYAML: arbitrary code execution through full_load', 'pyyaml', '5.3.1', '5.4', 'pypi', 9.8, 0.12, 0, 'imported', 1, [], 'requirements.txt', { cwe: ['CWE-20'] }],
  [5, 'CVE-2023-38545', 'curl: heap buffer overflow in the SOCKS5 handshake', 'curl', '7.88.1-10', '7.88.1-10+deb12u4', 'deb', 9.8, 0.31, 0, 'unknown', 0, [], '', { cwe: ['CWE-787'] }],
  [5, 'CVE-2024-6387', 'OpenSSH: race condition in the sshd signal handler (regreSSHion)', 'openssh-server', '1:9.2p1-2', '1:9.2p1-2+deb12u3', 'deb', 8.1, 0.63, 0, 'unknown', 0, [], '', { cwe: ['CWE-364'] }],
  [1, 'CVE-2024-39338', 'axios: server-side request forgery through path-relative URLs', 'axios', '1.6.0', '1.7.4', 'npm', 7.5, 0.03, 0, 'imported', 1, [], 'package-lock.json', { cwe: ['CWE-918'] }],
  [1, 'CVE-2023-45133', '@babel/traverse: code execution when compiling crafted code', '@babel/traverse', '7.22.5', '7.23.2', 'npm', 9.3, 0.001, 0, 'not_imported', 0, ['@babel/core@7.22.5'], 'package-lock.json', { cwe: ['CWE-184'], dev: true }],
  [1, 'CVE-2024-4068', 'braces: unbounded memory use on imbalanced braces', 'braces', '3.0.2', '3.0.3', 'npm', 7.5, 0.004, 0, 'unknown', 0, ['tailwindcss@3.3.3', 'chokidar@3.5.3'], 'package-lock.json', { cwe: ['CWE-1050'] }],
  [1, 'CVE-2021-23337', 'lodash: command injection through template', 'lodash', '4.17.20', '4.17.21', 'npm', 7.2, 0.009, 0, 'imported', 1, [], 'package-lock.json', { cwe: ['CWE-94'] }],
  [7, 'CVE-2022-25883', 'semver: slow regular expression in range parsing', 'semver', '7.3.7', '7.5.2', 'npm', 7.5, 0.002, 0, 'unknown', 0, ['nodemon@2.0.19', 'simple-update-notifier@1.0.7'], 'package-lock.json', { cwe: ['CWE-1333'] }],
  [1, 'CVE-2024-45296', 'path-to-regexp: slow regular expression on routes with two parameters', 'path-to-regexp', '0.1.7', '0.1.10', 'npm', 7.5, 0.001, 0, 'imported', 0, ['express@4.18.2'], 'package-lock.json', { cwe: ['CWE-1333'] }],
  [1, 'CVE-2024-29041', 'express: open redirect with malformed URLs', 'express', '4.18.2', '4.19.2', 'npm', 6.1, 0.001, 0, 'imported', 1, [], 'package-lock.json', { cwe: ['CWE-601'] }],
  [2, 'CVE-2024-34069', 'Werkzeug: code execution through the debugger on a developer machine', 'werkzeug', '3.0.2', '3.0.3', 'pypi', 7.5, 0.02, 0, 'imported', 0, ['flask@3.0.2'], 'requirements.txt', { cwe: ['CWE-352'] }],
  [2, 'CVE-2023-32681', 'requests: Proxy-Authorization header leaks to the destination on redirect', 'requests', '2.28.1', '2.31.0', 'pypi', 6.1, 0.06, 0, 'imported', 1, [], 'requirements.txt', { cwe: ['CWE-200'] }],
  [2, 'CVE-2024-35195', 'requests: certificate checks stay off for the whole session', 'requests', '2.28.1', '2.32.0', 'pypi', 5.6, 0.0004, 0, 'imported', 1, [], 'requirements.txt', { cwe: ['CWE-670'] }],
  [4, 'CVE-2024-24786', 'protobuf-go: endless loop when unmarshalling invalid JSON', 'google.golang.org/protobuf', '1.31.0', '1.33.0', 'go', 7.5, 0.0005, 0, 'not_called', 0, ['google.golang.org/grpc@1.58.2'], 'go.mod', { cwe: ['CWE-835'] }],
];
// project, kind, severity, rule, title, file, line, snippet, remediation, resource, cwe
const R = [
  [2, 'code', 'high', 'wardori.python.sql-injection', 'SQL query built from request data', 'app/reports/views.py', 88, 'def monthly(request):\n    month = request.args["month"]\n    q = f"SELECT * FROM charges WHERE month = \'{month}\'"\n    return db.session.execute(text(q)).all()', 'Pass the value as a bound parameter:\n\ntext("SELECT * FROM charges WHERE month = :m"), {"m": month}', '', ['CWE-89']],
  [1, 'code', 'high', 'wardori.js.path-traversal', 'File path taken from the URL without a check', 'server/routes/assets.js', 31, 'router.get("/assets/:name", (req, res) => {\n  const file = path.join(ROOT, req.params.name);\n  res.sendFile(file);\n});', 'Resolve the path and check that it is still inside ROOT before you open it.', '', ['CWE-22']],
  [4, 'code', 'medium', 'wardori.go.tls-insecure-skip-verify', 'TLS certificate checks are turned off', 'internal/upstream/client.go', 52, '\ttr := &http.Transport{\n\t\tTLSClientConfig: &tls.Config{InsecureSkipVerify: true},\n\t}', 'Add the internal CA to RootCAs and remove InsecureSkipVerify.', '', ['CWE-295']],
  [3, 'code', 'medium', 'wardori.java.weak-hash', 'MD5 used to hash a password', 'src/main/java/com/acme/billing/Users.java', 140, 'MessageDigest md = MessageDigest.getInstance("MD5");\nbyte[] digest = md.digest(password.getBytes(UTF_8));', 'Use a password hash such as Argon2id or bcrypt.', '', ['CWE-328']],
  [2, 'secret', 'critical', 'aws-access-token', 'AWS access key committed to the repository', 'scripts/backup.sh', 4, 'export AWS_ACCESS_KEY_ID=AKIA****************', 'Revoke the key in AWS first. Then remove it from the file and load it from the environment. Rewriting history does not make a leaked key safe.', '', ['CWE-798']],
  [2, 'secret', 'high', 'github-pat', 'Hard-coded secret: github pat', 'scripts/release.sh', 9, 'export GITHUB_TOKEN=REDACTED', 'Revoke or rotate the credential, then load it from the environment or a secret manager.', '', ['CWE-798']],
  [3, 'secret', 'high', 'private-key', 'Private key committed to the repository', 'config/keys/partner.pem', 1, '-----BEGIN RSA PRIVATE KEY-----\n[redacted]', 'Replace the key pair with the partner, then remove the file.', '', ['CWE-321']],
  [6, 'iac', 'critical', 'AWS-0107', 'Security group allows SSH from the whole internet', 'modules/bastion/main.tf', 23, '  ingress {\n    from_port   = 22\n    to_port     = 22\n    protocol    = "tcp"\n    cidr_blocks = ["0.0.0.0/0"]\n  }', 'Set cidr_blocks to the office or VPN range.', 'aws_security_group.bastion', []],
  [6, 'iac', 'high', 'AVD-KSV-0017', 'Container runs in privileged mode', 'k8s/agents/daemonset.yaml', 41, '          securityContext:\n            privileged: true', 'Set privileged to false and add only the capabilities the agent needs.', 'DaemonSet/node-agent', []],
  [6, 'iac', 'high', 'AVD-AWS-0132', 'S3 bucket is not encrypted with a customer managed key', 'modules/logs/bucket.tf', 8, 'resource "aws_s3_bucket" "logs" {\n  bucket = "acme-logs"\n}', 'Add a server-side encryption configuration with a KMS key.', 'aws_s3_bucket.logs', []],
  [1, 'iac', 'medium', 'AVD-DS-0002', 'Image runs as root', 'Dockerfile', 1, 'FROM node:22-slim', 'Add a USER instruction with a non-root user.', '', []],
];
const RESIDUAL = [
  ['Buffer over-read when parsing a crafted file', 'libtiff6', '4.5.0-6', 'deb'],
  ['Integer overflow in the archive reader', 'libarchive13', '3.6.2-1', 'deb'],
  ['Use of a predictable temporary file', 'coreutils', '9.1-1', 'deb'],
  ['Denial of service through deep nesting', 'libexpat1', '2.5.0-1', 'deb'],
  ['Information leak in error messages', 'libgnutls30', '3.7.9-2', 'deb'],
  ['Improper input check in the locale loader', 'libc-bin', '2.36-9', 'deb'],
  ['Slow regular expression on long input', 'minimatch', '3.0.4', 'npm'],
  ['Prototype pollution through merge', 'deep-extend', '0.4.1', 'npm'],
  ['Timing difference in signature comparison', 'elliptic', '6.5.4', 'npm'],
];

const score = (f) => {
  let s = f.cvss ? f.cvss * 70 : { critical: 680, high: 540, medium: 350, low: 150 }[f.severity];
  s += (f.kev ? 150 : 0) + 150 * (f.epss ?? 0) + (f.package?.fixedVersion ? 50 : 0) + (f.reachability === 'called' ? 100 : f.reachability === 'imported' ? 40 : 0) + (f.keyCheck?.status === 'active' ? 300 : 0);
  s *= f.reachability === 'not_called' ? 0.5 : f.reachability === 'not_imported' ? 0.7 : 1;
  return Math.round(Math.min(1000, s * (f.package?.dev ? 0.6 : 1)));
};
export const findings = [];
function push(f, seen) {
  const p = projects.find((x) => x.id === f.projectId);
  const id = findings.length + 101;
  Object.assign(f, { id, fingerprint: `fp${id}`, projectName: p.name, status: f.status ?? 'open', firstSeen: ago(seen), lastSeen: p.lastScanAt, fixedAt: f.fixedAt ?? null, ignoreUntil: f.ignoreUntil ?? null, ownerId: f.status === 'ignored' ? [2, 1, 5, undefined][id % 4] : undefined, ignoredBy: f.status === 'ignored' && id % 5 === 0 ? 'policy' : undefined, score: score(f) });
  f.history = [{ at: f.firstSeen, actor: 'wardori', action: 'opened', note: 'Found by the scan of ' + (p.branch || p.name) }];
  if (f.status === 'fixed') f.history.unshift({ at: f.fixedAt, actor: 'wardori', action: 'fixed', note: '' });
  if (f.status === 'ignored') f.history.unshift({ at: ago(3), actor: 'member@example.com', action: 'ignored', note: f.ignoreReason });
  findings.push(f);
}
for (const [projectId, ruleId, title, name, version, fixedVersion, ecosystem, cvss, epss, kev, reachability, direct, parents, file, x] of V)
  push({ projectId, kind: ecosystem === 'deb' ? 'container' : 'sca', ruleId, aliases: x.aliases, title, description: x.description ?? `${title}. Versions of ${name} before ${fixedVersion} are affected.`, severity: sevOf(cvss), cvss, epss, kev: !!kev, cwe: x.cwe, references: [...nvd(ruleId), ...(x.refs ?? [])], package: { name, version, ecosystem, fixedVersion, direct: !!direct, dev: !!x.dev, path: [...parents, `${name}@${version}`], file }, location: { file }, sources: ecosystem === 'deb' ? ['trivy'] : ['osv-scanner', 'trivy'], reachability, uses: reachability === 'imported' && ecosystem === 'npm' ? [{ name: 'verify', file: 'src/auth/session.ts', line: 12, inAdvisory: true }, { name: 'sign', file: 'src/auth/token.ts', line: 48 }] : undefined }, 2 + rnd() * 26);
for (const [projectId, kind, severity, ruleId, title, file, line, snippet, remediation, resource, cwe] of R)
  push({ projectId, kind, ruleId, title, severity, cwe, remediation, references: [], location: { file, startLine: line, endLine: line + snippet.split('\n').length - 1, snippet, resource }, sources: [{ code: 'opengrep', secret: 'gitleaks', iac: 'trivy' }[kind]], reachability: 'unknown', keyCheck: /^(github|slack|stripe)/.test(ruleId) ? { status: findings.some((f) => f.keyCheck) ? 'refused' : 'active', host: 'api.github.com', at: ago(0.2) } : undefined }, 1 + rnd() * 40);
push({ projectId: 7, kind: 'license', ruleId: 'license/AGPL-3.0-only', title: 'AGPL-3.0-only licence is denied by policy', severity: 'medium', references: [], package: { name: 'mermaid-server', version: '0.4.2', ecosystem: 'npm', direct: true, dev: false, licenses: ['AGPL-3.0-only'], path: ['mermaid-server@0.4.2'], file: 'package-lock.json' }, location: { file: 'package-lock.json' }, sources: ['policy'], reachability: 'unknown' }, 9);
for (let k = 0; k < 118; k++) {
  const [title, name, version, ecosystem] = pick(RESIDUAL);
  const deb = ecosystem === 'deb';
  const cvss = +(rnd() < 0.45 ? 2.2 + rnd() * 1.7 : 4 + rnd() * (rnd() < 0.2 ? 4 : 2.9)).toFixed(1);
  const roll = rnd();
  const status = roll < 0.66 ? 'open' : roll < 0.92 ? 'fixed' : 'ignored';
  const seen = 4 + rnd() * 70;
  push({ projectId: deb ? 5 : pick([1, 3, 7, 8]), kind: deb ? 'container' : 'sca', ruleId: `EXAMPLE-2025-${1000 + k}`, title: `${name}: ${title.toLowerCase()}`, description: `Sample record. ${title} in ${name}.`, severity: sevOf(cvss), cvss, epss: +(rnd() * 0.02).toFixed(4), references: [], package: { name, version, ecosystem, fixedVersion: rnd() < 0.4 ? `${version}.1` : undefined, direct: false, dev: rnd() < 0.15, path: deb ? [] : ['sample-parent@2.0.1', `${name}@${version}`], file: deb ? '' : 'package-lock.json' }, location: { file: deb ? '' : 'package-lock.json' }, sources: ['trivy'], reachability: 'unknown', status, fixedAt: status === 'fixed' ? ago(rnd() * Math.min(seen, 28)) : null, ignoreReason: status === 'ignored' ? 'The affected command is not in the image path we run. Checked with the platform team.' : undefined, ignoreUntil: status === 'ignored' && rnd() < 0.5 ? ago(k % 2 ? -60 : -20) : null }, seen);
}

const SEV = ['critical', 'high', 'medium', 'low', 'unknown'];
const count = (fs) => Object.fromEntries(SEV.map((s) => [s, fs.filter((f) => f.severity === s).length]));
export const stale = { days: 14 };
export const schedule = { day: 1, hour: 8 };
const isStale = (p) => features.staleProjects && (!p.lastScanAt || Date.now() - new Date(p.lastScanAt).getTime() > stale.days * DAY);
export const withCounts = (p) => {
  const open = findings.filter((f) => f.projectId === p.id && f.status === 'open');
  return { ...p, stale: isStale(p), githubIssues: p.id === 7 || !p.repoUrl ? '' : p.githubIssues ? 'confirmed' : 'unconfirmed', open: count(open), score: Math.max(0, ...open.map((f) => f.score)) };
};
export function upgrades(user, env, q) {
  const groups = {};
  let unfixable = 0;
  for (const f of findings) {
    const p = visible(user, env).find((x) => x.id === f.projectId);
    if (!p || f.status !== 'open' || !['sca', 'container'].includes(f.kind) || (q.get('project') && String(p.id) !== q.get('project'))) continue;
    if (q.get('q') && !`${f.package.name} ${f.ruleId} ${f.package.file}`.toLowerCase().includes(q.get('q').toLowerCase())) continue;
    if (!f.package.fixedVersion) { unfixable++; continue; }
    const { name, version, ecosystem, file, direct, path, fixedVersion } = f.package;
    (groups[[p.id, name, version, file]] ??= { projectId: p.id, projectName: p.name, environment: p.environment, kind: f.kind, ecosystem, name, version, file, direct, path, fixedVersion, major: fixedVersion.split('.')[0] !== version.split('.')[0], list: [] }).list.push(f);
  }
  const all = Object.values(groups).map(({ list, ...g }) => ({ ...g, counts: count(list), issues: list.length, score: Math.max(...list.map((f) => f.score)), kev: list.some((f) => f.kev), findings: list.map(({ id, ruleId, severity, title }) => ({ id, ruleId, severity, title })) })).sort((a, b) => b.score - a.score || b.issues - a.issues);
  const offset = Number(q.get('offset') ?? 0);
  return { items: all.slice(offset, offset + Number(q.get('limit') ?? 50)), total: all.length, issues: all.reduce((n, g) => n + g.issues, 0), unfixable };
}
const RANK = ['none', 'viewer', 'developer', 'member', 'admin'];
export const covers = (s, name, env) => (s.project === null || (s.project.endsWith('*') ? name.startsWith(s.project.slice(0, -1)) : name === s.project)) && (s.environment === null || s.environment === env);
const mine = (user) => grants.filter((g) => (g.subjectType === 'user' ? g.subjectId === user.id : groups.find((x) => x.id === g.subjectId)?.members.some((m) => m.id === user.id)));
export function access(user, name, env) {
  const all = [{ role: user.role, via: 'organisation role' }, ...mine(user).filter((g) => covers(g, name, env)).map((g) => ({ role: g.role, via: g.subjectType === 'user' ? 'grant' : `group ${groups.find((x) => x.id === g.subjectId).name}` }))].filter((a) => a.role !== 'none');
  const role = all.reduce((best, a) => (RANK.indexOf(a.role) > RANK.indexOf(best) ? a.role : best), 'none');
  return { role, via: all.filter((a) => a.role === role).map((a) => a.via) };
}
export const atLeast = (role, need) => RANK.indexOf(role) >= RANK.indexOf(need);
export const features = {
  sla: false, slaSlack: false, manualScan: true, scheduledScan: true, webhookScan: true, reportUpload: true,
  scanDependencies: true, scanCode: true, scanSecrets: true, scanSecretHistory: false, checkKeys: true, staleProjects: true, upgrades: true, scanConfig: true, scanLicenses: true,
  ignoreIssues: true, aiExport: true, packages: true, trends: true, slackNew: true, riskOwner: true, export: true, tickets: false, weeklyReport: !process.env.MOCK_NO_SLACK, automation: false, aiTriage: false,
};
export const ai = { configured: false, available: !process.env.MOCK_NO_KEY, keySet: false, model: 'claude-opus-5-6', models: ['claude-opus-5-6', 'claude-opus-5-5', 'claude-sonnet-5-6', 'claude-haiku-5-5'], dailyLimit: 50, usedToday: 0 };
export const canSuggest = (user, f) => features.aiTriage && ai.keySet && f.status !== 'fixed' && ['sca', 'container', 'code', 'iac'].includes(f.kind) && issueFor(user, f).canTriage;
export const automationRules = [
  { id: 1, name: 'Unused low dependency noise', enabled: true, action: { type: 'ignore', reason: 'Not imported and no fix available', days: 30 }, conditions: { severities: ['low', 'medium'], kinds: ['sca'], environment: null, project: 'storefront', only: ['notImported', 'noFix'] }, createdAt: ago(10), createdBy: 'admin@example.com', ignoring: 2, waiting: 0, lastError: '', lastErrorAt: null },
  { id: 2, name: 'Critical production tickets', enabled: true, action: { type: 'ticket', target: 'jira' }, conditions: { severities: ['critical'], environment: 'production' }, createdAt: ago(4), createdBy: 'admin@example.com', ignoring: 0, waiting: 1, lastError: '', lastErrorAt: null },
];
export const slaDays = { critical: 7, high: 30, medium: 90, low: 180 };
const dueAt = (f) => (features.sla && f.status === 'open' && slaDays[f.severity] ? new Date(new Date(f.firstSeen).getTime() + slaDays[f.severity] * 86_400_000).toISOString() : null);
const isOverdue = (f) => Boolean(dueAt(f)) && dueAt(f) <= new Date().toISOString();
export const me = (u) => ({ ...u, features, canCreateProjects: atLeast(u.role, 'member') || mine(u).some((g) => atLeast(g.role, 'member')) });
/** The projects a user may see, in one environment when `env` is set ("-" = unassigned). */
export const visible = (user, env) => projects.map((p) => ({ ...p, role: access(user, p.name, p.environment).role })).filter((p) => p.role !== 'none' && (!env || p.environment === (env === '-' ? '' : env)));
export const ownersOf = (p) => users.filter((u) => access(u, p.name, p.environment).role !== 'none').map(({ id, email }) => ({ id, email }));
const ownerOf = (f, p) => {
  const u = features.riskOwner && f.status === 'ignored' && f.ignoredBy !== 'policy' && f.ignoredBy !== 'rule' && users.find((x) => x.id === f.ownerId);
  return u ? { id: u.id, email: u.email, hasAccess: ownersOf(p).some((o) => o.id === u.id) } : null;
};
export const issueFor = (user, f) => {
  const p = projects.find((x) => x.id === f.projectId);
  return { ...f, ignoredBy: f.status === 'ignored' ? (f.ignoredBy ?? 'user') : '', owner: ownerOf(f, p), ticket: (features.tickets && f.ticket) || null, dueAt: dueAt(f), overdue: isOverdue(f), environment: p.environment, canTriage: atLeast(access(user, p.name, p.environment).role, 'member') };
};

export const ticketTargets = (user, f) => {
  if (!features.tickets || f.status !== 'open' || !issueFor(user, f).canTriage || (f.ticket && f.ticket.status !== 'unknown' && f.ticket.url)) return [];
  return [jira.configured && jira.available && 'jira', projects.find((p) => p.id === f.projectId).githubIssues && 'github', ...Object.keys(trackers).filter((t) => trackers[t].configured && trackers[t].available)].filter(Boolean);
};

export function query(q, seen) {
  const list = (k) => q.get(k)?.split(',').filter(Boolean);
  const [sev, kind, s] = [list('severity'), list('kind'), q.get('q')?.toLowerCase()];
  const sort = { severity: (a, b) => SEV.indexOf(a.severity) - SEV.indexOf(b.severity) || b.score - a.score, newest: (a, b) => b.firstSeen.localeCompare(a.firstSeen), expiry: (a, b) => (a.ignoreUntil ?? '9').localeCompare(b.ignoreUntil ?? '9') }[q.get('sort') ?? (q.get('expiring') ? 'expiry' : '')] ?? ((a, b) => b.score - a.score);
  return findings
    .filter((f) => seen.has(f.projectId) && (!q.get('status') || f.status === q.get('status')) && (!q.get('project') || String(f.projectId) === q.get('project')) && (!sev || sev.includes(f.severity)) && (!kind || kind.includes(f.kind)) && (!q.get('reach') || f.reachability === q.get('reach')) && (!q.get('kev') || f.kev) && (!q.get('key') || f.keyCheck?.status === q.get('key')) && (q.get('overdue') !== '1' || isOverdue(f)) && (!q.get('expiring') || (q.get('expiring') === 'never' ? !f.ignoreUntil : f.ignoreUntil && f.ignoreUntil <= ago(-q.get('expiring')))) && (!q.get('fixable') || f.package?.fixedVersion) && (!s || `${f.ruleId} ${f.title} ${f.package?.name} ${f.location.file}`.toLowerCase().includes(s)))
    .sort(sort);
}
export function overview(user, env) {
  const mine = visible(user, env);
  const seen = new Set(mine.map((p) => p.id));
  const own = findings.filter((f) => seen.has(f.projectId));
  const open = own.filter((f) => f.status === 'open');
  const trend = Array.from({ length: 30 }, (_, i) => {
    const at = ago(29 - i);
    const c = count(own.filter((f) => f.firstSeen <= at && (f.status === 'open' || (f.fixedAt ?? at) > at)));
    return { date: at.slice(0, 10), critical: c.critical, high: c.high, medium: c.medium, low: c.low };
  });
  const byKind = {};
  for (const f of open) byKind[f.kind] = (byKind[f.kind] ?? 0) + 1;
  return { projects: mine.length, staleProjects: mine.filter(isStale).length, open: count(open), byKind, kev: open.filter((f) => f.kev).length, fixable: open.filter((f) => f.package?.fixedVersion).length, fixedLast30d: own.filter((f) => f.fixedAt).length, mttrDays: features.trends ? 11.4 : null, trend: features.trends ? trend : null, topProjects: mine.map(withCounts).sort((a, b) => b.score - a.score).slice(0, 5) };
}

export const runs = (bad) => [
  { name: 'osv-scanner', version: '2.0.2', kinds: ['sca'], status: 'ok', durationMs: 3420 },
  { name: 'trivy', version: '0.63.0', kinds: ['sca', 'iac'], status: 'ok', durationMs: 11280 },
  bad ? { name: 'opengrep', version: '1.6.0', kinds: ['code'], status: 'error', error: 'exit status 2: out of memory while parsing dist/vendor.bundle.js (38 MB)', durationMs: 61240 } : { name: 'opengrep', version: '1.6.0', kinds: ['code'], status: 'ok', durationMs: 18650 },
  { name: 'gitleaks', version: '8.27.2', kinds: ['secret'], status: 'ok', durationMs: 940 },
  { name: 'checkov', version: '', kinds: ['iac'], status: 'skipped', error: 'not enabled in .wardori.yml', durationMs: 0 },
];
const scan = (id, p, days, bad, o = {}) => ({ id, status: 'done', trigger: 'webhook', branch: p.branch, commit: ['9f2c1ab40e77', '41bd0ce9927a', 'c07e55d1b3f0'][id % 3], error: '', createdAt: new Date(new Date(ago(days)).getTime() - 41_000).toISOString(), finishedAt: ago(days), counts: withCounts(p).open, scanners: runs(bad), ...o });
export const scans = Object.fromEntries(
  projects.map((p) => {
    const d = (Date.now() - new Date(p.lastScanAt).getTime()) / DAY;
    const older = [scan(p.id * 10 + 1, p, d + 2.5, false), scan(p.id * 10, p, d + 6, true, { trigger: 'manual' })];
    if (p.id === 3) return [p.id, [scan(39, p, d, false, { status: 'failed', trigger: 'manual', commit: '', counts: {}, scanners: [], error: 'git clone failed: remote: Repository not found. Check the repository URL and WARDORI_GIT_TOKEN.' }), ...older]];
    return [p.id, [scan(p.id * 10 + 2, p, d, p.id === 1, p.repoUrl ? {} : { trigger: 'cli', commit: '' }), ...older]];
  }),
);
const LIC = ['MIT', 'MIT', 'MIT', 'ISC', 'Apache-2.0', 'BSD-3-Clause', 'BSD-2-Clause'];
const NAMES = 'accepts array-flatten body-parser bytes call-bind content-type cookie debug depd destroy ee-first encodeurl escape-html etag finalhandler forwarded fresh has-symbols http-errors iconv-lite inherits ipaddr.js media-typer merge-descriptors methods mime mime-db mime-types ms negotiator on-finished parseurl picocolors postcss proxy-addr qs range-parser raw-body react react-dom safe-buffer send serve-static setprototypeof side-channel statuses toidentifier type-is unpipe utils-merge vary vite zod'.split(' ');
export const packages = Object.fromEntries(
  projects.map((p) => {
    const own = findings.filter((f) => f.projectId === p.id && f.package).map((f) => ({ licenses: [pick(LIC)], ...f.package }));
    const fill = p.id === 1 || p.id === 7 ? NAMES.flatMap((name) => [0, 1, 2].slice(0, name.length % 3 || 1).map((v) => ({ name, version: `${1 + v}.${name.length}.${v}`, ecosystem: 'npm', direct: ['react', 'react-dom', 'vite', 'zod'].includes(name), dev: name === 'vite', licenses: rnd() < 0.05 ? [] : [pick(LIC)], file: 'package-lock.json' }))) : [];
    const seen = new Map([...own, ...fill].map((x) => [`${x.name}@${x.version}`, x]));
    return [p.id, [...seen.values()].sort((a, b) => a.name.localeCompare(b.name))];
  }),
);
export const audit = [
  { at: ago(0.1), actor: 'admin@example.com', action: 'login', target: '', detail: '' },
  { at: ago(3), actor: 'member@example.com', action: 'finding.ignore', target: 'EXAMPLE-2025-1007 in registry.acme.dev/web:2.14', detail: 'The affected command is not in the image path we run. Checked with the platform team.' },
  { at: ago(6), actor: 'member@example.com', action: 'project.scan', target: 'legacy-billing', detail: '' },
  { at: ago(12), actor: 'admin@example.com', action: 'token.create', target: 'Laptop, Mai', detail: '' },
  { at: ago(41), actor: 'admin@example.com', action: 'token.create', target: 'GitLab CI, payments', detail: '' },
  { at: ago(64), actor: 'admin@example.com', action: 'user.create', target: 'member@example.com', detail: 'member' },
];
