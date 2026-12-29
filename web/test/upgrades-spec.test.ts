// Tests of docs/specs/upgrades.md, U10 to U14. Vite compiles the pages, and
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

test('U10 the menu has Upgrades after Issues while the flag is on', async () => {
  answer([group()]);
  const menu = async (url: string, features: Flags) => {
    const nav = /<nav aria-label="Main">(.*?)<\/nav>/s.exec(await app(url, features));
    assert.ok(nav, 'no main menu');
    return nav[1]!;
  };
  const on = links(await menu('/', ON));
  assert.deepEqual(on.map((l) => l.text), ['Overview', 'Issues', 'Upgrades', 'Projects', 'Settings']);
  assert.equal(on[2]!.to, '/upgrades');
  assert.match(await menu('/upgrades', ON), /<a (?=[^>]*href="\/upgrades")(?=[^>]*aria-current="page")/, 'the menu does not show the page as the current one');
  for (const off of [{ upgrades: false, aiExport: true }, { aiExport: true }]) {
    assert.deepEqual(links(await menu('/', off as Flags)).map((l) => l.text), ['Overview', 'Issues', 'Projects', 'Settings']);
  }
});

test('U10 the address /upgrades shows the page', async () => {
  answer([group()]);
  const html = text(await app('/upgrades'));
  assert.doesNotMatch(html, /Page not found/);
  assert.match(html, /1 upgrade fixes 73 issues/);
});

test('U10 the page has a choice of environment and project, and a search', async () => {
  answer([group()]);
  const html = await upgrades();
  const options = [...html.matchAll(/<select\b[^>]*>(.*?)<\/select>/gs)].map((m) => text(m[1]!));
  assert.ok(options.some((o) => /production/.test(o) && /staging/.test(o)), `no choice of environment in ${JSON.stringify(options)}`);
  assert.ok(options.some((o) => /shop/.test(o)), `no choice of project in ${JSON.stringify(options)}`);
  assert.match(html, /<input[^>]*type="search"/);
});

test('U10 the page passes the filters of its address to the API', async () => {
  answer([group()]);
  await upgrades();
  for (const k of ['project', 'environment', 'q']) assert.ok(!query().get(k), `${k} without a filter: ${query()}`);
  await upgrades('/upgrades?project=5&environment=staging&q=lodash');
  for (const [k, v] of [['project', '5'], ['environment', 'staging'], ['q', 'lodash']] as const) assert.equal(query().get(k), v, `${k} in ${query()}`);
});

test('U10 the page has pages', async () => {
  answer([group()], { total: 1000 });
  await upgrades('/upgrades?project=5');
  const limit = Number(query().get('limit') ?? 50);
  assert.equal(Number(query().get('offset') ?? 0), 0);
  let next = '';
  globals.history = { pushState: (_: unknown, __: unknown, to: string) => void (next = to), replaceState: (_: unknown, __: unknown, to: string) => void (next = to) };
  globals.dispatchEvent = () => true;
  globals.scrollTo = () => {};
  press('Next');
  assert.ok(next.startsWith('/upgrades?'), `Next leads to "${next}"`);
  await upgrades(next);
  assert.equal(Number(query().get('offset')), limit);
  assert.equal(query().get('project'), '5');
});

test('U11 the top of the page has the numbers', async () => {
  const top = async (total: number, issues: number, unfixable: number) => {
    answer([group()], { total, issues, unfixable });
    return text(await upgrades());
  };
  const many = await top(18, 535, 7);
  assert.match(many, /\b18 upgrades fix 535 issues\b/);
  assert.match(many, /\b7 more issues have no fix yet/);
  const one = await top(1, 1, 0);
  assert.match(one, /\b1 upgrade fixes 1 issue\b(?!s)/);
  assert.doesNotMatch(one, /no fix yet/);
  assert.match(await top(1, 12, 0), /\b1 upgrade fixes 12 issues\b/);
  assert.match(await top(2, 2, 0), /\b2 upgrades fix 2 issues\b/);
});

test('U12 a row has the package, its place and its numbers', async () => {
  answer([group()]);
  const html = text(await upgrades());
  assert.match(html, /\blodash\b/);
  assert.match(html, /1\.2\.3 → 1\.2\.9/);
  for (const want of ['web/package-lock.json', 'shop', 'production', '41', '32', '987']) assert.ok(html.includes(want), `the page does not show ${want}: ${html}`);
  assert.doesNotMatch(html, /Major version|Known exploited|Comes in through/);
});

test('U12 a row has labels only when they apply', async () => {
  const row = async (over: object) => {
    answer([group(over)]);
    return text(await upgrades());
  };
  const major = await row({ major: true });
  assert.match(major, /Major version/);
  assert.doesNotMatch(major, /Known exploited/);
  const kev = await row({ kev: true });
  assert.match(kev, /Known exploited/);
  assert.doesNotMatch(kev, /Major version/);
  const path = ['express@4.0.0', 'body-parser@1.0.0', 'lodash@1.2.3'];
  assert.match(await row({ direct: false, path }), /Comes in through express/);
  assert.doesNotMatch(await row({ direct: true, path }), /Comes in through/);
  assert.doesNotMatch(await row({ direct: false }), /Comes in through/);
});

test('U12 a row opens to its issues', async () => {
  answer([group()]);
  const html = await upgrades();
  const details = /<details\b.*?<\/details>/s.exec(html)?.[0];
  assert.ok(details, 'no details element');
  const shown = links(details).filter((l) => l.to.startsWith('/issues/'));
  assert.deepEqual(shown.map((l) => l.to), ['/issues/71', '/issues/72']);
  for (const title of ['First bug', 'Second bug']) assert.ok(text(details).includes(title), `the list does not have ${title}`);
});

test('U13 Copy for AI copies the export of upgrades', async () => {
  answer([group()]);
  const html = text(await upgrades('/upgrades?project=5&environment=staging&q=lodash'));
  assert.ok(html.includes(AI_EXPORT_PRIVACY), 'no warning about privacy');
  const calls: string[] = [];
  let copied = '';
  const realFetch = globalThis.fetch;
  const realNavigator = Object.getOwnPropertyDescriptor(globalThis, 'navigator')!;
  try {
    globals.fetch = async (url: string) => {
      calls.push(url);
      return new Response('THE EXPORT', { headers: { 'Content-Type': 'text/markdown' } });
    };
    Object.defineProperty(globalThis, 'navigator', { configurable: true, value: { clipboard: { writeText: async (s: string) => void (copied = s) } } });
    press('Copy for AI');
    for (let i = 0; i < 100 && !copied; i++) await new Promise((r) => setTimeout(r, 10));
  } finally {
    globals.fetch = realFetch;
    Object.defineProperty(globalThis, 'navigator', realNavigator);
  }
  assert.equal(copied, 'THE EXPORT');
  assert.equal(calls.length, 1, `requests: ${calls}`);
  const { pathname, searchParams } = new URL(calls[0]!, 'http://localhost');
  assert.equal(pathname, '/api/upgrades/ai-markdown');
  assert.equal(searchParams.get('project'), '5');
  assert.equal(searchParams.get('environment'), 'staging');
});

test('U13 there is no Copy for AI while aiExport is off', async () => {
  answer([group()]);
  const html = text(await upgrades('/upgrades', { upgrades: true, aiExport: false }));
  assert.match(html, /1 upgrade fixes 73 issues/); // the rest of the page is there
  assert.doesNotMatch(html, /Copy for AI/);
  assert.ok(!html.includes(AI_EXPORT_PRIVACY));
});

test('U14 the page of a project links to its upgrades', async () => {
  answer([group()]);
  answers['/projects/5/scans'] = [];
  answers['/findings'] = { items: [], total: 0 };
  answers['/projects/5'] = {
    id: 5, name: 'shop', environment: 'production', role: 'admin', targetType: 'directory', repoUrl: 'https://github.com/acme/shop', branch: 'main', lastScanAt: '2026-12-28T00:00:00Z',
    lastScanStatus: 'done', lastScanPartial: false, lastScanNotes: [], open: {}, score: 0, githubIssues: '', stale: false,
  };
  const html = await render('/projects/5', '/src/pages/Project.tsx', 'ProjectPage', { props: { id: '5', tab: 'issues' } });
  assert.deepEqual(links(html).filter((l) => l.text === 'Upgrades').map((l) => l.to), ['/upgrades?project=5']);
});

test('U14 the feature flags have Upgrades', async () => {
  answers['/sla'] = { critical: 7, high: 30, medium: 90, low: 180 };
  answers['/stale-projects'] = { days: 14 };
  for (const on of [true, false]) {
    answers['/features'] = { upgrades: on, slackConfigured: false };
    const html = await render('/settings/features', '/src/pages/settings/FeatureFlags.tsx', 'FeatureFlags');
    const card = html.split('<section').find((s) => s.includes('<h3>Working with issues</h3>'));
    assert.ok(card, 'the group is missing');
    const label = card.split('<label').find((s) => /<span>Upgrades</.test(s));
    assert.ok(label, 'no flag "Upgrades" in the group');
    assert.equal(/<input[^>]* checked=""/.test(label), on, 'its switch does not show upgrades');
  }
});
