import { readFileSync } from 'node:fs';
import { defineConfig } from 'vite';
import { buildDocs } from './docs.mjs';
import { FAQ, HOME, head } from './seo.mjs';

// The same questions as in the FAQPage structured data: search engines want them visible on the page.
const inline = (s) => s.replace(/[&<>]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' })[c]).replace(/`([^`]+)`/g, '<code>$1</code>');
const faq = () => FAQ.map(({ q, a }) => `<details><summary>${inline(q)}</summary><p>${inline(a)}</p></details>`).join('\n');

// index.html pulls in src/sections/<name>.html, so the page is complete HTML without JavaScript.
const sections = {
  name: 'sections',
  transformIndexHtml: {
    order: 'pre',
    handler: (html) =>
      html.replace('<!-- seo -->', () => head(HOME)).replace(/<!-- section:(\w+) -->/g, (_, name) =>
        readFileSync(new URL(`src/sections/${name}.html`, import.meta.url), 'utf8')).replace('<!-- faq -->', faq),
  },
  handleHotUpdate({ file, server }) {
    if (file.endsWith('.html')) server.ws.send({ type: 'full-reload' });
  },
};

// Relative base: the site works on GitHub Pages under /wardori/ and on its own domain.
export default defineConfig({
  base: './',
  plugins: [sections],
  build: { rollupOptions: { input: [new URL('index.html', import.meta.url).pathname, new URL('404.html', import.meta.url).pathname, ...buildDocs()] } },
});
