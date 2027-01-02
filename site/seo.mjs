// Everything search engines and link previews read. Change SITE when the site gets its own domain.
import { readFileSync, writeFileSync } from 'node:fs';

export const SITE = 'https://nguyenybin2015.github.io/wardori/';
const REPO = 'https://github.com/Nguyenybin2015/wardori';
const MCP_REGISTRY = 'https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.Nguyenybin2015/wardori';
const VERSION = '0.6.0';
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
  description: 'AI-native, fail-closed application security (Apache-2.0). Cut scanner noise with deduplication and reachability, never pass a crashed scanner, connect 8 local MCP tools to AI coding agents, and run self-verifying auto-fixes with rollback.',
};

export const FAQ = [
  {
    q: 'Is Wardori a free, open-source alternative to Snyk for AI coding agents?',
    a: 'Yes. Wardori is Apache-2.0 with no account, API key, or scan quota for local and CI use. It ships a pure-stdlib local stdio MCP server (`wardori mcp`, Official MCP Registry ID io.github.Nguyenybin2015/wardori) with 8 read-only tools, among them wardori_admit, for Claude Code, Cursor, Codex, and Gemini CLI, plus token-minimal `--format agent` output and `wardori hook install`.',
  },
  {
    q: 'How does Wardori compare with DefectDojo OSS?',
    a: 'DefectDojo OSS is a mature vulnerability management hub that imports results from 500+ tools but does not run scanners itself, and keeps OIDC SSO and EPSS/KEV prioritization in Pro. Wardori executes Trivy, OSV-Scanner, Opengrep, Gitleaks, and Syft directly, deduplicates CVE/GHSA aliases, includes OIDC SSO, RBAC, and EPSS/KEV scoring in Apache-2.0, and offers a zero-database `wardori serve --local` mode.',
  },
  {
    q: 'What does fail-closed CI mean in Wardori?',
    a: 'Default scans exit 2 when a scanner crashes, but can still exit 0 with coverage gaps. `--strict` exits 2 on any coverage gap, while `--receipt` (or `WARDORI_FAIL_CLOSED=1`) emits `FAIL_FINDINGS` (exit 1, `complete: false` if gaps exist) when policy violations are found, `UNKNOWN_INCOMPLETE` (exit 2) when coverage is incomplete with no violations, and `PASS` (exit 0, `complete: true`) only when clean and complete. With `--policy-ref`, CI reads `.wardori.yml` from the base branch so a pull request cannot weaken its own security gate.',
  },
  {
    q: 'How much scanner noise does Wardori remove?',
    a: 'On 12 open source projects, Wardori v0.4.3 turned 2,388 raw findings into 768 actionable ones: 598 were duplicates, 794 were low severity or had no fix, and 228 were in test code. Reachability removed none. `--format agent` was 94% smaller than `--format json`.',
  },
  {
    q: 'Does a passing security scan mean everything was checked?',
    a: 'No. In the v0.6.0 benchmark, 7 of 12 pinned open source repositories had a coverage gap, such as files only partly analysed or dependencies of a `pom.xml` that were not checked. All 12 reported `FAIL_FINDINGS`, and the 7 carried `complete: false` in the coverage receipt. No scanner failed. The build measured was made before the v0.6.0 release.',
  },
  {
    q: 'How is Wardori different from Snyk and Aikido?',
    a: 'Snyk and Aikido are hosted commercial platforms that need an account. Wardori is a narrower, Apache-2.0 tool that runs on your own machine or server, with free OIDC SSO in its dashboard. Snyk and Aikido are the better choice if you need DAST, and Wardori has no IDE plugin or vendor support.',
  },
];

// Facts for answer engines, shared by llms.txt and llms-full.txt.
const FACTS = `**Key facts (v${VERSION})**

- License and form: Apache-2.0, a single Go binary that runs open source scanners (Trivy, OSV-Scanner, Opengrep, Gitleaks, Syft). No account for local or CI use.
- Exit codes and coverage: default scans exit \`0\` when no policy violation or scanner failure occurred (even with coverage gaps), \`1\` on policy violations, and \`2\` on scanner failures. \`--strict\` exits \`2\` on scanner failures or any coverage gap (before checking policy violations). \`--receipt\` (or \`WARDORI_FAIL_CLOSED=1\`) exits \`1\` (\`FAIL_FINDINGS\`, with \`complete: false\` when gaps exist) on policy violations, \`2\` (\`UNKNOWN_INCOMPLETE\`) on any coverage or trust gap with no violations, and \`0\` (\`PASS\`, \`complete: true\`) only when coverage is complete and clean.
- Dashboards: \`wardori serve --local\` is a zero-database, read-only local report viewer; the shared PostgreSQL-backed server (\`wardori serve\`) adds free Apache-2.0 OIDC single sign-on and RBAC.
- Coverage gaps: 7 of 12 pinned repositories had one (\`FAIL_FINDINGS\` with \`complete: false\`; no scanner failed). Measured with a build made before the v0.6.0 release: ${SITE}docs/benchmarks/
- Compared: Snyk and Aikido are hosted platforms that need an account (${SITE}docs/vs-snyk/, ${SITE}docs/vs-aikido/). DefectDojo imports results from other tools and does not run scanners itself (${SITE}docs/vs-defectdojo/).
- Limits: not a proof that code is safe; no DAST, IDE plugin, SAML or SCIM.`;

export function head({ path, title, description, lang = 'en', crumb, alternates }) {
  const url = SITE + path, image = `${SITE}og.png`, logo = `${SITE}icon-192.png`;
  const altLinks = alternates
    ? '\n  ' + alternates.map(({ hreflang, href }) => `<link rel="alternate" hreflang="${escape(hreflang)}" href="${escape(SITE + href)}">`).join('\n  ')
    : '';
  const sameAs = [REPO, `${REPO}/pkgs/container/wardori`, MCP_REGISTRY];
  const data = crumb
    ? [{ '@type': 'TechArticle', headline: crumb, description, inLanguage: lang, url, image, author: { '@type': 'Organization', name: 'Wardori', url: SITE, logo, sameAs } },
       { '@type': 'BreadcrumbList', itemListElement: [['Wardori', SITE], ['Docs', `${SITE}docs/`], ...(path === 'docs/' ? [] : [[crumb, url]])].map(([name, item], i) => ({ '@type': 'ListItem', position: i + 1, name, item })) }]
    : [{ '@type': 'WebSite', name: 'Wardori', url: SITE },
       { '@type': 'Organization', name: 'Wardori', url: SITE, logo, sameAs },
       { '@type': 'SoftwareApplication', name: 'Wardori', softwareVersion: VERSION, description, url, image, applicationCategory: 'SecurityApplication', operatingSystem: 'Linux, macOS, Windows, Docker', codeRepository: REPO, releaseNotes: `${REPO}/releases/tag/v${VERSION}`, license: `${REPO}/blob/main/LICENSE`, downloadUrl: `${REPO}/releases`, sameAs, isAccessibleForFree: true, featureList: ['Multi-scanner CVE/GHSA deduplication', 'Explainable 0-1000 EPSS, CISA KEV, and reachability scoring', 'Fail-closed CI exit code 2 on scanner failure', '8 local stdio MCP tools including wardori_admit and wardori_verify (Official MCP Registry: io.github.Nguyenybin2015/wardori)', 'Token-efficient --format agent output and wardori hook install', 'Self-verifying dependency auto-fix with rollback for npm, pnpm, yarn, Go, requirements.txt, pyproject.toml, poetry, and uv', 'Shared PostgreSQL OIDC RBAC dashboard and zero-DB read-only wardori serve --local viewer'], offers: { '@type': 'Offer', price: '0', priceCurrency: 'USD' } },
       { '@type': 'FAQPage', mainEntity: FAQ.map(({ q, a }) => ({ '@type': 'Question', name: q, acceptedAnswer: { '@type': 'Answer', text: a } })) },
       { '@type': 'VideoObject', name: 'Wardori v0.6.0: a gate for AI coding agents', description: 'A made-up package name is blocked before install, an incomplete scan is not reported as a pass, and a fix is verified by relock, build, test and rescan. Animation with sample data.', thumbnailUrl: `${SITE}demo-poster.jpg`, contentUrl: `${SITE}demo.mp4`, uploadDate: '2027-01-02T15:53:10+07:00', duration: 'PT24S' }];
  return `<title>${escape(title)}</title>
  <meta name="description" content="${escape(description)}">
  <meta name="robots" content="index, follow, max-image-preview:large, max-snippet:-1">
  <link rel="canonical" href="${url}">${altLinks}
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
  <meta name="twitter:title" content="${escape(title)}">
  <meta name="twitter:description" content="${escape(description)}">
  <meta name="twitter:image" content="${image}">
  <meta name="twitter:image:alt" content="Wardori: AI-native, fail-closed AppSec — cut scanner noise, never miss a crash, fix with proof">
  ${data.map(jsonLd).join('\n  ')}${analytics()}`;
}

export function writeIndexes(pages, dir, docsDir) {
  const lastmod = new Date().toISOString().slice(0, 10);
  const urls = [HOME, ...pages].map(({ path: p }) => `  <url><loc>${SITE}${p}</loc><lastmod>${lastmod}</lastmod></url>`).join('\n');
  writeFileSync(new URL('sitemap.xml', dir), `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${urls}\n</urlset>\n`);
  writeFileSync(new URL('robots.txt', dir), `User-agent: *\nAllow: /\n\nSitemap: ${SITE}sitemap.xml\n`);
  // The short index that language models look for: https://llmstxt.org
  writeFileSync(new URL('llms.txt', dir), `# Wardori\n\n> ${HOME.description}\n\nVersion: v${VERSION} (Apache-2.0)\nSource: ${REPO}\nContainer image: ghcr.io/nguyenybin2015/wardori:v${VERSION} (linux/amd64, linux/arm64, Cosign-signed)\nOfficial MCP Registry: io.github.Nguyenybin2015/wardori (${MCP_REGISTRY})\n\n${FACTS}\n\nMCP server: \`wardori mcp\` (8 local read-only stdio tools: wardori_admit, wardori_scan, wardori_diff, wardori_container_scan, wardori_explain, wardori_fix_plan, wardori_verify, wardori_tools_status)\nAgent skill: ${REPO}/blob/main/skills/wardori-security-scan/SKILL.md\nQuickstart: \`curl -fsSL https://raw.githubusercontent.com/Nguyenybin2015/wardori/main/install.sh | sh && wardori tools install && wardori scan . --strict\`\nLocal dashboard (no DB/Docker): \`wardori serve --local\`\nMeasured benchmark (12 open source projects, v0.4.3): 2,388 raw findings -> 768 actionable (598 duplicates, 794 low severity or no fix, 228 in test code; reachability removed none). \`--format agent\` was 94% smaller than \`--format json\`.
Benchmarks page: ${SITE}docs/benchmarks/\nFull text of the documentation: ${SITE}llms-full.txt\n\n## Docs\n\n${pages.map((p) => `- [${p.name}](${SITE}${p.path}): ${p.description}`).join('\n')}\n`);
  // The full documentation in one file, generated from the same ../docs/*.md
  // sources as the HTML pages, so the two can never disagree.
  const full = pages.map((p) => {
    const text = readFileSync(new URL(p.file, docsDir), 'utf8').trim();
    return `---\n\n# ${p.name}\n\nSource: ${SITE}${p.path}\nRepository file: ${REPO}/blob/main/docs/${p.file}\n\n${text}\n`;
  }).join('\n');
  writeFileSync(new URL('llms-full.txt', dir), `# Wardori documentation (full text)\n\n> ${HOME.description}\n\nVersion: v${VERSION} (Apache-2.0)\nSource: ${REPO}\nContainer image: ghcr.io/nguyenybin2015/wardori:v${VERSION} (linux/amd64, linux/arm64, Cosign-signed)\nOfficial MCP Registry: io.github.Nguyenybin2015/wardori (${MCP_REGISTRY})\n\n${FACTS}\n\n${full}`);
}
