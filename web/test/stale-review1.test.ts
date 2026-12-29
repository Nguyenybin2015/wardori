// Tests of the first review of docs/specs/stale-projects.md, S8. Vite compiles the pages, and they
// are rendered to HTML at a URL, with fixed answers of the API.
import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { createServer, type ViteDevServer } from 'vite';
import { staleLabel } from '../src/scanState.ts';

const answers: Record<string, unknown> = {};
let asked: string[] = [];
(globalThis as Record<string, unknown>).__answer = (path: string | null) => {
  if (path) asked.push(path);
  return { data: answers[(path ?? '').split('?')[0]!], loading: false, reload() {}, setData() {} };
};

let vite: ViteDevServer;
before(async () => {
  vite = await createServer({
    root: fileURLToPath(new URL('..', import.meta.url)),
    configFile: false,
    appType: 'custom',
    logLevel: 'error',
    server: { middlewareMode: true, hmr: false, ws: false, watch: null },
    optimizeDeps: { noDiscovery: true, include: [] },
    plugins: [
      {
        name: 'fixed-answers',
        enforce: 'pre',
        transform(code, id) {
          if (!id.endsWith('/src/api.ts')) return;
          assert.ok(code.includes('export function useApi<'), 'useApi has moved');
          return code.replace('export function useApi<', 'export const useApi = (path: string | null) => (globalThis as any).__answer(path);\nfunction unusedApi<');
        },
      },
    ],
  });
});
after(() => vite.close());

/** Renders a component of a page at a URL. */
async function render(url: string, file: string, component: string, props: object = {}): Promise<string> {
  const { createElement } = await import('react');
  const { renderToStaticMarkup } = await import('react-dom/server');
  const page = await vite.ssrLoadModule(file);
  const { SessionCtx } = await vite.ssrLoadModule('/src/session.ts');
  const { Router } = await vite.ssrLoadModule('/src/router.tsx');
  const { pathname, search, hash, origin } = new URL(url, 'http://localhost');
  (globalThis as Record<string, unknown>).location = { pathname, search, hash, origin };
  asked = [];
  const session = { user: { id: 1, email: 'a@example.com', role: 'admin', canCreateProjects: true, features: { staleProjects: true } }, logout() {}, reload() {} };
  return renderToStaticMarkup(createElement(SessionCtx.Provider, { value: session }, createElement(Router, null, createElement(page[component], props))));
}
const text = (html: string) => html.replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ');
/** The addresses that a page links to. */
const links = (html: string) => [...html.matchAll(/<a\b[^>]*\shref="([^"]*)"/g)].map((m) => new URL(m[1]!.replaceAll('&amp;', '&'), 'http://localhost'));

const DAY = 86_400_000;
const ago = (days: number) => new Date(Date.now() - days * DAY).toISOString();
const project = (over: object) => ({
  id: 5, name: 'app', environment: '', role: 'admin', targetType: 'directory', repoUrl: 'https://github.com/acme/app', branch: 'main', lastScanAt: ago(1),
  lastScanStatus: 'done', lastScanPartial: false, lastScanNotes: [], open: {}, score: 0, githubIssues: '', stale: false, ...over,
});
const LABEL = /Not scanned for|Never scanned/;

test('the filter can be removed when its list fails to load', async () => {
  answers['/projects'] = undefined;
  assert.match(text(await render('/projects?stale=1', '/src/pages/Projects.tsx', 'ProjectsPage')), /show all projects/i);
});
