// Everything search engines and link previews read. Change SITE when the site gets its own domain.
import { readFileSync, writeFileSync } from 'node:fs';

export const SITE = 'https://nguyenybin2015.github.io/wardori/';
const REPO = 'https://github.com/Nguyenybin2015/wardori';
const GA_ID = (process.env.GA_MEASUREMENT_ID ?? 'G-HZD1C62NDS').trim();
const analytics = () => (/^G-[A-Z0-9]+$/i.test(GA_ID)
  ? `\n  <script async src="https://www.googletagmanager.com/gtag/js?id=${GA_ID}"></script>\n  <script>window.dataLayer=window.dataLayer||[];function gtag(){dataLayer.push(arguments);}gtag('js',new Date());gtag('config','${GA_ID}');</script>`
  : '');
const escape = (s) => s.replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' })[c]);
// "<" could close the script element.
const jsonLd = (data) => `<script type="application/ld+json">${JSON.stringify({ '@context': 'https://schema.org', ...data }).replaceAll('<', '\\u003c')}</script>`;

export const HOME = {
  path: '',
  title: 'Wardori: AI-native, fail-closed open source AppSec',
  description: 'AI-native, fail-closed application security (Apache-2.0). Cut scanner noise with deduplication and reachability, never pass a crashed scanner, connect 7 local MCP tools to AI coding agents, and run self-verifying auto-fixes with rollback.',
};

export function head({ path, title, description, lang = 'en', crumb }) {
  const url = SITE + path, image = `${SITE}og.png`, logo = `${SITE}icon-192.png`;
  const data = crumb
    ? [{ '@type': 'TechArticle', headline: crumb, description, inLanguage: lang, url, image, author: { '@type': 'Organization', name: 'Wardori', url: SITE, logo } },
       { '@type': 'BreadcrumbList', itemListElement: [['Wardori', SITE], ['Docs', `${SITE}docs/`], ...(path === 'docs/' ? [] : [[crumb, url]])].map(([name, item], i) => ({ '@type': 'ListItem', position: i + 1, name, item })) }]
    : [{ '@type': 'WebSite', name: 'Wardori', url: SITE },
       { '@type': 'Organization', name: 'Wardori', url: SITE, logo, sameAs: [REPO, `${REPO}/pkgs/container/wardori`] },
       { '@type': 'SoftwareApplication', name: 'Wardori', softwareVersion: '0.4.1', description, url, image, applicationCategory: 'SecurityApplication', operatingSystem: 'Linux, macOS, Docker', license: `${REPO}/blob/main/LICENSE`, downloadUrl: `${REPO}/releases`, sameAs: [REPO, `${REPO}/pkgs/container/wardori`], isAccessibleForFree: true, featureList: ['Multi-scanner CVE/GHSA deduplication', 'Explainable 0-1000 EPSS, CISA KEV, and reachability scoring', 'Fail-closed CI exit code 2 on scanner failure', '7 local stdio MCP tools including wardori_verify', 'Token-efficient --format agent output and wardori hook install', 'Self-verifying dependency auto-fix with rollback for npm, pnpm, yarn, Go, requirements.txt, pyproject.toml, poetry, and uv', 'Minimal OIDC RBAC dashboard and zero-DB wardori serve --local mode'], offers: { '@type': 'Offer', price: '0', priceCurrency: 'USD' } },
       { '@type': 'VideoObject', name: 'Wardori demo: from noisy scanners to verified fixes', description: 'A scan in the terminal, findings ranked in the dashboard, one CVE explained point by point, and a verified upgrade plan. Sample data.', thumbnailUrl: `${SITE}demo-poster.jpg`, contentUrl: `${SITE}demo.mp4`, uploadDate: '2026-12-25T00:00:00+07:00', duration: 'PT50S' }];
  return `<title>${escape(title)}</title>
  <meta name="description" content="${escape(description)}">
  <link rel="canonical" href="${url}">
  <meta property="og:type" content="${crumb ? 'article' : 'website'}">
  <meta property="og:site_name" content="Wardori">
  <meta property="og:title" content="${escape(title)}">
  <meta property="og:description" content="${escape(description)}">
  <meta property="og:url" content="${url}">
  <meta property="og:locale" content="${lang === 'vi' ? 'vi_VN' : 'en_US'}">
  <meta property="og:image" content="${image}">
  <meta property="og:image:width" content="1200">
  <meta property="og:image:height" content="630">
  <meta property="og:image:alt" content="Wardori: AI-native, fail-closed AppSec — cut scanner noise, never miss a crash, fix with proof">
  <meta name="twitter:card" content="summary_large_image">
  ${data.map(jsonLd).join('\n  ')}${analytics()}`;
}

export function writeIndexes(pages, dir, docsDir) {
  const urls = [HOME, ...pages].map(({ path: p }) => `  <url><loc>${SITE}${p}</loc></url>`).join('\n');
  writeFileSync(new URL('sitemap.xml', dir), `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${urls}\n</urlset>\n`);
  writeFileSync(new URL('robots.txt', dir), `User-agent: *\nAllow: /\n\nSitemap: ${SITE}sitemap.xml\n`);
  // The short index that language models look for: https://llmstxt.org
  writeFileSync(new URL('llms.txt', dir), `# Wardori\n\n> ${HOME.description}\n\nVersion: v0.4.1 (Apache-2.0)\nSource: ${REPO}\nContainer image: ghcr.io/nguyenybin2015/wardori (linux/amd64, linux/arm64, Cosign-signed)\nMCP server: \`wardori mcp\` (7 local read-only stdio tools: wardori_scan, wardori_diff, wardori_container_scan, wardori_explain, wardori_fix_plan, wardori_verify, wardori_tools_status)\nAgent skill: ${REPO}/blob/main/skills/wardori-security-scan/SKILL.md\nFull text of the documentation: ${SITE}llms-full.txt\n\n## Docs\n\n${pages.map((p) => `- [${p.name}](${SITE}${p.path}): ${p.description}`).join('\n')}\n`);
  // The full documentation in one file, generated from the same ../docs/*.md
  // sources as the HTML pages, so the two can never disagree.
  const full = pages.map((p) => {
    const text = readFileSync(new URL(p.file, docsDir), 'utf8').trim();
    return `---\n\n# ${p.name}\n\nSource: ${SITE}${p.path}\nRepository file: ${REPO}/blob/main/docs/${p.file}\n\n${text}\n`;
  }).join('\n');
  writeFileSync(new URL('llms-full.txt', dir), `# Wardori documentation (full text)\n\n> ${HOME.description}\n\nVersion: v0.4.1 (Apache-2.0)\nSource: ${REPO}\nContainer image: ghcr.io/nguyenybin2015/wardori (linux/amd64, linux/arm64, Cosign-signed)\n\n${full}`);
}
