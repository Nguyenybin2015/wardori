import { readFileSync } from 'node:fs';
import { defineConfig } from 'vite';
import { buildDocs } from './docs.mjs';
import { HOME, head } from './seo.mjs';

// index.html pulls in src/sections/<name>.html, so the page is complete HTML without JavaScript.
const sections = {
  name: 'sections',
  transformIndexHtml: {
    order: 'pre',
    handler: (html) =>
      html.replace('<!-- seo -->', () => head(HOME)).replace(/<!-- section:(\w+) -->/g, (_, name) =>
        readFileSync(new URL(`src/sections/${name}.html`, import.meta.url), 'utf8')),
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
