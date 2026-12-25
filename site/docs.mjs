// Turns ../docs/*.md into site/docs/<name>/index.html, so the website and the repository never disagree.
import { mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { posix } from 'node:path';
import { Marked } from 'marked';

const REPO = 'https://github.com/Nguyenybin2015/wardori';
const PAGES = [
  { file: 'README.md', path: '', name: 'Overview', group: 'Start' },
  { file: 'install.md', path: 'install/', name: 'Install the command line', group: 'Start' },
  { file: 'self-hosting.md', path: 'self-hosting/', name: 'Self-hosting', group: 'Run the server' },
  { file: 'sign-in.md', path: 'sign-in/', name: 'Sign-in and access', group: 'Run the server' },
  { file: 'ci.md', path: 'ci/', name: 'Run in CI', group: 'Use it' },
  { file: 'configuration.md', path: 'configuration/', name: 'Configuration', group: 'Use it' },
  { file: 'install.vi.md', path: 'vi/', name: 'Cài đặt (tiếng Việt)', group: 'Other languages', lang: 'vi' },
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
  <title>${page.path ? `${page.name} | Wardori docs` : 'Wardori documentation'}</title>
  <meta name="theme-color" content="#0b2027">
  <link rel="icon" href="${deep}favicon.svg" type="image/svg+xml">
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
  return PAGES.map((p) => new URL(`docs/${p.path}index.html`, here).pathname);
}
