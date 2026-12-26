// Turns ../docs/*.md into site/docs/<name>/index.html, so the website and the repository never disagree.
import { mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { posix } from 'node:path';
import { Marked } from 'marked';
import { head, writeIndexes } from './seo.mjs';

const REPO = 'https://github.com/Nguyenybin2015/wardori';
const PAGES = [
  { file: 'README.md', title: 'Wardori documentation: scan, host and configure',
    description: 'How to install the Wardori security scanner, host its dashboard with Docker, connect single sign-on, run it in CI and set the policy.',
    path: '', name: 'Overview', group: 'Start' },
  { file: 'install.md', title: 'Install the Wardori CLI on Linux and macOS',
    description: 'Install the open source Wardori scanner with one line, run the first scan of your code, dependencies, secrets and containers, and read the result.',
    path: 'install/', name: 'Install the command line', group: 'Start' },
  { file: 'self-hosting.md', title: 'Self-host Wardori with Docker Compose',
    description: 'Run your own application security dashboard: Docker Compose setup, TLS with Caddy or nginx, backup, restore, upgrades, monitoring and hardening.',
    path: 'self-hosting/', name: 'Self-hosting', group: 'Run the server' },
  { file: 'sign-in.md', title: 'Single sign-on and access control in Wardori',
    description: 'Connect Google Workspace, Microsoft Entra ID, Okta or Keycloak over OpenID Connect, and grant roles by project and environment.',
    path: 'sign-in/', name: 'Sign-in and access', group: 'Run the server' },
  { file: 'ci.md', title: 'Security scans in GitHub Actions and GitLab CI | Wardori',
    description: 'Scan every pull request with the Wardori GitHub Action or GitLab template. Exit codes, SARIF output, baselines and safe settings for forks.',
    path: 'ci/', name: 'Run in CI', group: 'Use it' },
  { file: 'configuration.md', title: 'Wardori configuration and .wardori.yml policy',
    description: 'Every environment variable of the server and command line, and the policy file: what fails a build, ignore rules with an end date, licence rules.',
    path: 'configuration/', name: 'Configuration', group: 'Use it' },
  { file: 'ai-agents.md', title: 'Use Wardori from an AI coding agent',
    description: 'Let Claude Code, Cursor, Codex or Gemini CLI install Wardori, run a security scan and read the ranked JSON report. No account or API key needed.',
    path: 'ai-agents/', name: 'AI coding agents', group: 'Use it' },
  { file: 'vs-snyk.md', title: 'Wardori vs Snyk: self-hosted open source vs hosted platform',
    description: 'Wardori compared with Snyk on hosting, accounts, pricing model, scan scope, dashboard and reachability, with sources checked 2026-12-26 and Wardori limits stated.',
    path: 'vs-snyk/', name: 'Wardori vs Snyk', group: 'Compare' },
  { file: 'vs-aikido.md', title: 'Wardori vs Aikido: self-hosted scanner vs code-to-cloud platform',
    description: 'Wardori compared with Aikido on hosting, accounts, pricing model, scan scope, dashboard and reachability, with sources checked 2026-12-26 and Wardori limits stated.',
    path: 'vs-aikido/', name: 'Wardori vs Aikido', group: 'Compare' },
  { file: 'vs-defectdojo.md', title: 'Wardori vs DefectDojo: scanner vs vulnerability management',
    description: 'Wardori scans and ranks findings itself; DefectDojo imports results from 500+ tools and manages triage. Compared on hosting, pricing, scope and limits, checked 2026-12-26.',
    path: 'vs-defectdojo/', name: 'Wardori vs DefectDojo', group: 'Compare' },
  { file: 'install.vi.md', title: 'Cài đặt Wardori: quét bảo mật mã nguồn mở, tự host',
    description: 'Hướng dẫn tiếng Việt: cài Wardori bằng một dòng lệnh, chạy dashboard bằng Docker, đăng nhập SSO, phân quyền theo dự án và quét tự động trong CI.',
    path: 'vi/', name: 'Cài đặt (tiếng Việt)', group: 'Other languages', lang: 'vi' },
];
const here = new URL('./', import.meta.url);
const logo = readFileSync(new URL('src/sections/nav.html', here), 'utf8').match(/<svg[\s\S]*?<\/svg>/)[0];
const escape = (s) => s.replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' })[c]);
const plain = (html) => html.replace(/<[^>]+>/g, '');
// The same anchors as GitHub, so that links work in both places.
const slug = (html) => plain(html).replace(/&[a-z0-9#]+;/g, '').toLowerCase().replace(/[^\p{L}\p{M}\p{N}\s_-]/gu, '').trim().replace(/\s/g, '-');

export function buildDocs() {
  rmSync(new URL('docs/', here), { recursive: true, force: true });
  PAGES.forEach((page, index) => {
    const up = page.path ? '../' : './'; // to the root of the documentation
    const toc = [];
    const link = (href) => {
      if (/^([a-z]+:|#)/.test(href)) return href;
      const [target, hash] = href.split('#');
      const known = PAGES.find((p) => p.file === target);
      const anchor = hash ? `#${hash}` : '';
      return known ? `${up}${known.path}${anchor}` : `${REPO}/blob/main/${posix.normalize(`docs/${target}`)}${anchor}`;
    };
    const marked = new Marked({
      renderer: {
        heading({ tokens, depth }) {
          const html = this.parser.parseInline(tokens), id = slug(html);
          if (depth === 1) return `<h1>${html}</h1>\n`;
          if (depth === 2) toc.push({ id, text: plain(html) });
          return `<h${depth} id="${id}">${html} <a class="anchor" href="#${id}" aria-label="Link to this section">#</a></h${depth}>\n`;
        },
        link({ href, tokens }) { return `<a href="${escape(link(href))}">${this.parser.parseInline(tokens)}</a>`; },
        code({ text }) { return `<div class="block"><pre tabindex="0"><code>${escape(text)}</code></pre></div>\n`; },
        table(token) {
          const cell = (tag) => (c) => `<${tag}>${this.parser.parseInline(c.tokens)}</${tag}>`;
          const rows = token.rows.map((r) => `<tr>${r.map(cell('td')).join('')}</tr>`).join('');
          return `<div class="table" tabindex="0"><table><thead><tr>${token.header.map(cell('th')).join('')}</tr></thead><tbody>${rows}</tbody></table></div>\n`;
        },
      },
    });
    const body = marked.parse(readFileSync(new URL(`../docs/${page.file}`, here), 'utf8'));
    const item = (p) => `<li><a href="${up}${p.path}"${p === page ? ' aria-current="page"' : ''}${p.lang ? ` lang="${p.lang}"` : ''}>${p.name}</a></li>`;
    const menu = [...new Set(PAGES.map((p) => p.group))].map((g) => `<h2>${g}</h2><ul>${PAGES.filter((p) => p.group === g).map(item).join('')}</ul>`).join('');
    const step = (p, word) => (p && !p.lang && !page.lang ? `<a class="${word.toLowerCase()}" href="${up}${p.path}"><span>${word}</span> ${p.name}</a>` : '<span></span>');
    const deep = page.path ? '../../' : '../';
    const html = `<!doctype html>
<html lang="${page.lang ?? 'en'}">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  ${head({ ...page, path: `docs/${page.path}`, crumb: page.name })}
  <meta name="theme-color" content="#0b2027">
  <link rel="icon" href="${deep}favicon.ico" sizes="48x48">
  <link rel="icon" href="${deep}favicon-48x48.png" type="image/png" sizes="48x48">
  <link rel="icon" href="${deep}favicon-96x96.png" type="image/png" sizes="96x96">
  <link rel="icon" href="${deep}favicon.svg" type="image/svg+xml">
  <link rel="apple-touch-icon" href="${deep}apple-touch-icon.png" sizes="180x180">
  <script type="module" src="/src/docs.js"></script>
</head>
<body class="docs">
  <a class="skip" href="#main">Skip to content</a>
  <header class="top"><div>
    <a class="logo" href="${deep}" aria-label="Wardori home">${logo}</a>
    <nav aria-label="Main"><a href="${up}" class="here">Docs</a><a href="${deep}#film" class="roomy">Demo</a><a href="${REPO}">GitHub</a></nav>
  </div></header>
  <div class="page">
    <details class="menu" open><summary>All pages</summary><nav aria-label="Documentation">${menu}</nav></details>
    <main id="main">
      <article>${body}</article>
      <footer><div class="steps">${step(PAGES[index - 1], 'Previous')}${step(PAGES[index + 1], 'Next')}</div>
        <a href="${REPO}/edit/main/docs/${page.file}">Edit this page on GitHub</a></footer>
    </main>
    ${toc.length > 2 ? `<nav class="toc" aria-label="On this page"><h2>${page.lang === 'vi' ? 'Trong trang này' : 'On this page'}</h2><ul>${toc.map((t) => `<li><a href="#${t.id}">${t.text}</a></li>`).join('')}</ul></nav>` : ''}
  </div>
</body>
</html>
`;
    mkdirSync(new URL(`docs/${page.path}`, here), { recursive: true });
    writeFileSync(new URL(`docs/${page.path}index.html`, here), html);
  });
  writeIndexes(PAGES.map((p) => ({ ...p, path: `docs/${p.path}` })), new URL('public/', here), new URL('../docs/', here));
  return PAGES.map((p) => new URL(`docs/${p.path}index.html`, here).pathname);
}
