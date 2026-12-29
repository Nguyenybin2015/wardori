// Tests of docs/specs/stale-projects.md, S8. Vite compiles the pages, and they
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

test('S8 staleLabel counts whole days since the last complete scan', () => {
  const now = new Date('2026-12-29T12:00:00Z');
  const at = (ms: number) => staleLabel({ stale: true, lastScanAt: new Date(now.getTime() - ms).toISOString() }, now);
  assert.equal(at(15 * DAY - 1000), 'Not scanned for 14 days');
  assert.equal(at(15 * DAY), 'Not scanned for 15 days');
  assert.equal(at(400 * DAY), 'Not scanned for 400 days');
});

test('S8 staleLabel names projects that were never scanned', () => {
  assert.equal(staleLabel({ stale: true, lastScanAt: null }, new Date()), 'Never scanned');
});

test('S8 staleLabel is empty for projects that are not stale', () => {
  assert.equal(staleLabel({ stale: false, lastScanAt: ago(100) }, new Date()), '');
  assert.equal(staleLabel({ stale: false, lastScanAt: null }, new Date()), '');
});

test('S8 the list of projects labels stale projects', async () => {
  const list = async (over: object) => {
    answers['/projects'] = [project(over)];
    return text(await render('/projects', '/src/pages/Projects.tsx', 'ProjectsPage'));
  };
  assert.match(await list({ stale: true, lastScanAt: ago(20.5) }), /Not scanned for 20 days/);
  assert.match(await list({ stale: true, lastScanAt: null, lastScanStatus: '' }), /Never scanned/);
  assert.doesNotMatch(await list({ stale: false, lastScanAt: ago(20.5) }), LABEL);
});

test('S8 the page of a project labels a stale project', async () => {
  answers['/projects/5/scans'] = [];
  answers['/findings'] = { items: [], total: 0 };
  answers['/projects'] = [];
  const page = async (over: object) => {
    answers['/projects/5'] = project(over);
    return text(await render('/projects/5', '/src/pages/Project.tsx', 'ProjectPage', { id: '5', tab: 'issues' }));
  };
  assert.match(await page({ stale: true, lastScanAt: ago(20.5) }), /Not scanned for 20 days/);
  assert.match(await page({ stale: true, lastScanAt: null, lastScanStatus: '' }), /Never scanned/);
  assert.doesNotMatch(await page({ stale: false, lastScanAt: ago(20.5) }), LABEL);
});

const overview = (staleProjects: number) => ({
  projects: 9, open: {}, byKind: {}, kev: 0, fixable: 0, fixedLast30d: 0, mttrDays: null, trend: [], topProjects: [], staleProjects,
});
const staleLinks = (html: string) => links(html).filter((u) => u.pathname === '/projects' && u.searchParams.get('stale') === '1');

test('S8 the overview warns about stale projects and links to them', async () => {
  const page = async (url: string, stale: number) => {
    answers['/overview'] = overview(stale);
    return render(url, '/src/pages/Overview.tsx', 'OverviewPage');
  };
  const many = await page('/', 3);
  assert.match(text(many), /\b3 projects have not been scanned lately/);
  assert.deepEqual(staleLinks(many).map((u) => u.searchParams.get('environment')), [null]);
  assert.match(text(await page('/', 1)), /\b1 project has not been scanned lately/);
  const inEnv = await page('/?environment=staging', 2);
  assert.match(text(inEnv), /\b2 projects have not been scanned lately/);
  assert.deepEqual(staleLinks(inEnv).map((u) => u.searchParams.get('environment')), ['staging']);
  const none = await page('/', 0);
  assert.doesNotMatch(text(none), /scanned lately/);
  assert.equal(staleLinks(none).length, 0);
});

test('S8 the list of projects passes the filter of its address to the API', async () => {
  answers['/projects'] = [project({ stale: true, lastScanAt: ago(20) })];
  const query = async (url: string) => {
    await render(url, '/src/pages/Projects.tsx', 'ProjectsPage');
    const lists = asked.filter((p) => p.split('?')[0] === '/projects');
    assert.equal(lists.length, 1, `requests for projects: ${lists}`);
    return Object.fromEntries(new URL(lists[0]!, 'http://localhost').searchParams);
  };
  assert.deepEqual(await query('/projects'), {});
  assert.deepEqual(await query('/projects?environment=staging'), { environment: 'staging' });
  assert.deepEqual(await query('/projects?stale=1'), { stale: '1' });
  assert.deepEqual(await query('/projects?stale=1&environment=staging'), { stale: '1', environment: 'staging' });
});

test('S8 the filtered list of projects has a button to remove the filter', async () => {
  // The specification does not name the button: it is a control that only the filtered list has.
  const controls = async (url: string) => {
    const html = await render(url, '/src/pages/Projects.tsx', 'ProjectsPage');
    return [...html.matchAll(/<(a|button)\b([^>]*)>(.*?)<\/\1>/gs)].map((m) => ({
      name: `${text(m[3]!).trim()} ${/aria-label="([^"]*)"/.exec(m[2]!)?.[1] ?? ''}`.trim(),
      href: /\shref="([^"]*)"/.exec(m[2]!)?.[1],
    }));
  };
  for (const data of [[project({ stale: true, lastScanAt: ago(20) })], []]) {
    answers['/projects'] = data;
    const plain = (await controls('/projects')).map((c) => c.name);
    const added = (await controls('/projects?stale=1')).filter((c) => !plain.includes(c.name) && !c.href?.includes('stale='));
    assert.ok(added.length > 0, `no control to remove the filter from a list of ${data.length}`);
    assert.ok(added.every((c) => c.name), 'the control has no name');
  }
});

test('S8 the feature flags have stale projects with the number of days', async () => {
  answers['/sla'] = { critical: 7, high: 30, medium: 90, low: 180 };
  answers['/stale-projects'] = { days: 21 };
  for (const on of [true, false]) {
    answers['/features'] = { staleProjects: on, slackConfigured: false };
    const html = await render('/settings/features', '/src/pages/settings/FeatureFlags.tsx', 'FeatureFlags');
    const card = html.split('<section').find((s) => s.includes('<h3>Working with issues</h3>'));
    assert.ok(card, 'the group is missing');
    const label = card.split('<label').find((s) => text(`<${s}`).includes('Projects not scanned lately'));
    assert.ok(label, 'no flag "Projects not scanned lately" in the group');
    assert.equal(/<input[^>]* checked=""/.test(label), on, 'its switch does not show staleProjects');
    const days = [...html.matchAll(/<input\b[^>]*>/g)].map((m) => m[0]).filter((i) => i.includes('type="number"') && i.includes('value="21"'));
    assert.equal(days.length, 1, 'no input with the number of days');
  }
});
