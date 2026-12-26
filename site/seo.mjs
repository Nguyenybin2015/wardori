// Everything search engines and link previews read. Change SITE when the site gets its own domain.
import { readFileSync, writeFileSync } from 'node:fs';

export const SITE = 'https://nguyenybin2015.github.io/wardori/';
const REPO = 'https://github.com/Nguyenybin2015/wardori';
const escape = (s) => s.replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' })[c]);
// "<" could close the script element.
const jsonLd = (data) => `<script type="application/ld+json">${JSON.stringify({ '@context': 'https://schema.org', ...data }).replaceAll('<', '\\u003c')}</script>`;

export const HOME = {
  path: '',
  title: 'Wardori: open source, self-hosted security scanner',
  description: 'Scan dependencies, code, containers, infrastructure and secrets with proven open source scanners. One list without duplicates, ranked by real-world risk. Self-hosted, Apache-2.0.',
};

export function head({ path, title, description, lang = 'en', crumb }) {
  const url = SITE + path, image = `${SITE}og.png`, logo = `${SITE}icon-192.png`;
  const data = crumb
    ? [{ '@type': 'TechArticle', headline: crumb, description, inLanguage: lang, url, image, author: { '@type': 'Organization', name: 'Wardori', url: SITE, logo } },
       { '@type': 'BreadcrumbList', itemListElement: [['Wardori', SITE], ['Docs', `${SITE}docs/`], ...(path === 'docs/' ? [] : [[crumb, url]])].map(([name, item], i) => ({ '@type': 'ListItem', position: i + 1, name, item })) }]
    : [{ '@type': 'WebSite', name: 'Wardori', url: SITE },
       { '@type': 'Organization', name: 'Wardori', url: SITE, logo, sameAs: [REPO, `${REPO}/pkgs/container/wardori`] },
       { '@type': 'SoftwareApplication', name: 'Wardori', description, url, image, applicationCategory: 'SecurityApplication', operatingSystem: 'Linux, macOS, Docker', license: `${REPO}/blob/main/LICENSE`, downloadUrl: `${REPO}/releases`, sameAs: [REPO, `${REPO}/pkgs/container/wardori`], isAccessibleForFree: true, offers: { '@type': 'Offer', price: '0', priceCurrency: 'USD' } },
       { '@type': 'VideoObject', name: 'Wardori demo: from one command to one ranked list', description: 'A scan in the terminal, the findings ranked in the dashboard, one CVE explained point by point, and the upgrade plan. Sample data.', thumbnailUrl: `${SITE}demo-poster.jpg`, contentUrl: `${SITE}demo.mp4`, uploadDate: '2026-12-25T00:00:00+07:00', duration: 'PT50S' }];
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
  <meta property="og:image:alt" content="Wardori: every scanner you would run, one list you will read">
  <meta name="twitter:card" content="summary_large_image">
  ${data.map(jsonLd).join('\n  ')}`;
}

export function writeIndexes(pages, dir, docsDir) {
  const urls = [HOME, ...pages].map(({ path: p }) => `  <url><loc>${SITE}${p}</loc></url>`).join('\n');
  writeFileSync(new URL('sitemap.xml', dir), `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${urls}\n</urlset>\n`);
  writeFileSync(new URL('robots.txt', dir), `User-agent: *\nAllow: /\n\nSitemap: ${SITE}sitemap.xml\n`);
  // The short index that language models look for: https://llmstxt.org
  writeFileSync(new URL('llms.txt', dir), `# Wardori\n\n> ${HOME.description}\n\nSource: ${REPO}\nContainer image: ghcr.io/nguyenybin2015/wardori (linux/amd64, linux/arm64, Cosign-signed)\nFull text of the documentation: ${SITE}llms-full.txt\n\n## Docs\n\n${pages.map((p) => `- [${p.name}](${SITE}${p.path}): ${p.description}`).join('\n')}\n`);
  // The full documentation in one file, generated from the same ../docs/*.md
  // sources as the HTML pages, so the two can never disagree.
  const full = pages.map((p) => {
    const text = readFileSync(new URL(p.file, docsDir), 'utf8').trim();
    return `---\n\n# ${p.name}\n\nSource: ${SITE}${p.path}\nRepository file: ${REPO}/blob/main/docs/${p.file}\n\n${text}\n`;
  }).join('\n');
  writeFileSync(new URL('llms-full.txt', dir), `# Wardori documentation (full text)\n\n> ${HOME.description}\n\nSource: ${REPO}\nContainer image: ghcr.io/nguyenybin2015/wardori (linux/amd64, linux/arm64, Cosign-signed)\n\n${full}`);
}
