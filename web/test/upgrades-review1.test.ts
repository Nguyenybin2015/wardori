// Tests of the first review of docs/specs/upgrades.md, U10 to U14. Vite compiles the pages, and
// they are rendered to HTML at a URL, with fixed answers of the API.
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { after, before, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { createServer, type ViteDevServer } from 'vite';
import { AI_EXPORT_PRIVACY } from '../src/ai-export.ts';

const globals = globalThis as Record<string, any>;
const answers: Record<string, unknown> = {};
let asked: string[] = [];
globals.__answer = (path: string | null) => {
  if (path) asked.push(path);
  return { data: answers[(path ?? '').split('?')[0]!], loading: false, reload() {}, setData() {} };
};

// The buttons of the last page, so that a test can press them: a page that is rendered to HTML has no events.
interface Pressed { onClick?: (e: object) => void; disabled?: boolean; children?: unknown }
let buttons: Pressed[] = [];
const require = createRequire(import.meta.url);
for (const [name, fns] of [['react/jsx-runtime', ['jsx', 'jsxs']], ['react/jsx-dev-runtime', ['jsxDEV']]] as const) {
  const runtime = require(name);
  for (const fn of fns) {
    const real = runtime[fn];
    runtime[fn] = (type: unknown, props: Pressed, ...rest: unknown[]) => {
      if (type === 'button') buttons.push(props);
      return real(type, props, ...rest);
    };
  }
}
const words = (node: unknown): string => (Array.isArray(node) ? node.map(words).join('') : typeof node === 'string' || typeof node === 'number' ? String(node) : '');
const press = (name: string) => {
  const found = buttons.filter((b) => words(b.children).trim() === name);
  assert.equal(found.length, 1, `buttons "${name}": ${found.length}`);
  assert.ok(!found[0]!.disabled, `the button "${name}" is disabled`);
  found[0]!.onClick?.({ preventDefault() {} });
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
          if (id.endsWith('/src/api.ts')) {
            assert.ok(code.includes('export function useApi<'), 'useApi has moved');
            return code.replace('export function useApi<', 'export const useApi = (path: string | null) => (globalThis as any).__answer(path);\nfunction unusedApi<');
          }
          if (id.endsWith('/src/App.tsx')) {
            // Signed in from the start: effects do not run here.
            assert.ok(code.includes('useState<User | null>()'), 'the user of App has moved');
            return code.replace('useState<User | null>()', 'useState<User | null | undefined>((globalThis as any).__user)');
          }
        },
      },
    ],
  });
});
after(() => vite.close());

type Flags = Record<string, boolean>;
const ON: Flags = { upgrades: true, aiExport: true };

/** Renders a component at a URL. */
async function render(url: string, file: string, component: string, { props = {}, features = ON }: { props?: object; features?: Flags } = {}): Promise<string> {
  const { createElement } = await import('react');
  const { renderToStaticMarkup } = await import('react-dom/server');
  const page = await vite.ssrLoadModule(file);
  const { SessionCtx } = await vite.ssrLoadModule('/src/session.ts');
  const { Router } = await vite.ssrLoadModule('/src/router.tsx');
  const { pathname, search, hash, origin } = new URL(url, 'http://localhost');
  globals.location = { pathname, search, hash, origin };
  globals.document = { documentElement: { dataset: {} } };
  asked = [];
  buttons = [];
  const user = { id: 1, email: 'a@example.com', role: 'admin', org: 'acme', canCreateProjects: true, features };
  globals.__user = user;
  const session = { user, logout() {}, reload() {} };
  return renderToStaticMarkup(createElement(SessionCtx.Provider, { value: session }, createElement(Router, null, createElement(page[component], props))));
}
const app = (url: string, features = ON) => render(url, '/src/App.tsx', 'App', { features });
const upgrades = (url = '/upgrades', features = ON) => render(url, '/src/pages/Upgrades.tsx', 'UpgradesPage', { features });

const plain = (html: string) => html.replaceAll('&#x27;', "'").replaceAll('&quot;', '"').replaceAll('&lt;', '<').replaceAll('&gt;', '>').replaceAll('&amp;', '&');
const text = (html: string) => plain(html.replace(/<[^>]*>/g, ' ')).replace(/\s+/g, ' ').trim();
/** The links of a page, with their text. */
const links = (html: string) => [...html.matchAll(/<a\b[^>]*\shref="([^"]*)"[^>]*>(.*?)<\/a>/gs)].map((m) => ({ to: plain(m[1]!), text: text(m[2]!) }));

const group = (over: object = {}) => ({
  projectId: 5, projectName: 'shop', environment: 'production', kind: 'sca', ecosystem: 'npm', name: 'lodash', version: '1.2.3', file: 'web/package-lock.json',
  direct: true, fixedVersion: '1.2.9', major: false, counts: { critical: 41, high: 32, medium: 0, low: 0, unknown: 0 }, issues: 73, score: 987, kev: false,
  findings: [
    { id: 71, ruleId: 'CVE-2026-0071', severity: 'critical', title: 'First bug' },
    { id: 72, ruleId: 'CVE-2026-0072', severity: 'high', title: 'Second bug' },
  ],
  ...over,
});
const answer = (items: object[], over: object = {}) => {
  answers['/upgrades'] = { items, total: items.length, issues: 73 * items.length, unfixable: 0, ...over };
  answers['/projects'] = [{ id: 5, name: 'shop', environment: 'production', open: {} }];
  answers['/environments'] = [{ name: 'production', projects: 1 }, { name: 'staging', projects: 0 }];
};
/** What the page asked of GET /upgrades. */
const query = () => {
  const lists = asked.filter((p) => p.split('?')[0] === '/upgrades');
  assert.equal(lists.length, 1, `requests for upgrades: ${lists}`);
  return new URL(lists[0]!, 'http://localhost').searchParams;
};

test('the choice of projects follows the environment', async () => {
  answer([group()]);
  await upgrades('/upgrades?environment=staging');
  assert.deepEqual(asked.filter((p) => p.startsWith('/projects')), ['/projects?environment=staging']);
});

test('a project that is not in the list is still shown as chosen', async () => {
  answer([group()]);
  assert.match(text(await upgrades('/upgrades?project=999')), /Unknown project/);
  assert.doesNotMatch(text(await upgrades('/upgrades?project=5')), /Unknown project/);
});
