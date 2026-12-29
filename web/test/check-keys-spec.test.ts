// Vite compiles the pages, and they are rendered to HTML at a URL, with fixed answers of the API.
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { after, before, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { createServer, type ViteDevServer } from 'vite';
import { explainScore } from '../src/score.ts';

const globals = globalThis as Record<string, any>;
const answers: Record<string, unknown> = {};
let asked: string[] = [];
globals.__answer = (path: string | null) => {
  if (path) asked.push(path);
  return { data: answers[(path ?? '').split('?')[0]!], loading: false, reload() {}, setData() {} };
};

// The buttons of the last page, so that a test can press them: a page that is rendered to HTML has no events.
interface Pressed { onClick?: (e: object) => void; children?: unknown }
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

const words = (node: unknown): string => (Array.isArray(node) ? node.map(words).join('') : typeof node === 'string' ? node : '');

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

/** Renders a component at a URL and returns its HTML. */
async function render(url: string, file: string, component: string, props: object = {}, features: Record<string, boolean> = {}): Promise<string> {
  const { createElement } = await import('react');
  const { renderToStaticMarkup } = await import('react-dom/server');
  const page = await vite.ssrLoadModule(file);
  const { SessionCtx } = await vite.ssrLoadModule('/src/session.ts');
  const { Router } = await vite.ssrLoadModule('/src/router.tsx');
  const { pathname, search, hash, origin } = new URL(url, 'http://localhost');
  globals.location = { pathname, search, hash, origin };
  asked = [];
  buttons = [];
  const session = { user: { id: 1, email: 'a@example.com', role: 'admin', features }, logout() {}, reload() {} };
  return renderToStaticMarkup(createElement(SessionCtx.Provider, { value: session }, createElement(Router, null, createElement(page[component], props))));
}
const text = (html: string) => html.replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').replace(/ ([.,])/g, '$1');

const issue = (status?: 'active' | 'refused') => ({
  id: 7, projectId: 1, projectName: 'app', environment: '', canTriage: true, status: 'open', firstSeen: '2026-12-01T00:00:00Z', lastSeen: '2026-12-01T00:00:00Z',
  fixedAt: null, ignoreUntil: null, ignoredBy: '', owner: null, ticket: null, dueAt: null, overdue: false, kind: 'secret', ruleId: 'github-pat', title: 'A title',
  severity: 'high', location: { file: 'src/a.py', startLine: 3 }, sources: ['gitleaks'], score: 540, ticketTargets: [], history: [],
  ...(status && { keyCheck: { status, host: 'api.github.com', at: '2026-12-28T12:00:00Z' } }),
});
const list = async (url: string, features: Record<string, boolean> = {}, status?: 'active' | 'refused') => {
  answers['/projects'] = [];
  answers['/findings'] = { items: [issue(status)], total: 1 };
  return text(await render(url, '/src/pages/Issues.tsx', 'IssueList', {}, features));
};
/** The filter for keys in what the page asked of GET /findings. */
const keyFilter = () => {
  const lists = asked.filter((p) => p.split('?')[0] === '/findings');
  assert.equal(lists.length, 1, `requests for issues: ${lists}`);
  return new URL(lists[0]!, 'http://localhost').searchParams.get('key');
};
const FILTER = 'Keys that still work';

test('K15 the list of issues marks a key that still works', async () => {
  assert.match(await list('/issues', {}, 'active'), /Key still works/);
  assert.doesNotMatch(await list('/issues', {}, 'refused'), /Key still works/);
  assert.doesNotMatch(await list('/issues'), /Key still works/);
});

test('K15 the page of an issue says what the check found', async () => {
  const page = async (status?: 'active' | 'refused') => {
    answers['/findings/7'] = issue(status);
    return text(await render('/issues/7', '/src/pages/Issue.tsx', 'IssuePage', { id: '7' }));
  };
  const active = await page('active');
  assert.match(active, /Key check/);
  assert.match(active, /Worked on [^.]*2026, at api\.github\.com\. Revoke it now\./);
  assert.doesNotMatch(active, /Refused by/);
  const refused = await page('refused');
  assert.match(refused, /Key check/);
  assert.match(refused, /Refused by api\.github\.com on [^.]*2026\. It may still work on a server of your own\./);
  assert.doesNotMatch(refused, /Worked on|Revoke it now/);
  assert.doesNotMatch(await page(), /Key check|Worked on|Refused by/);
});

test('K16 the filter is there while the flag is on or the filter is in use', async () => {
  assert.ok((await list('/issues', { checkKeys: true })).includes(FILTER), 'flag on: no filter');
  assert.equal(keyFilter(), null);
  assert.ok(!(await list('/issues', { checkKeys: false })).includes(FILTER), 'flag off: the filter is there');
  assert.ok((await list('/issues?key=active', { checkKeys: false })).includes(FILTER), 'in use: no filter');
  assert.equal(keyFilter(), 'active');
});

test('K16 the filter can be pressed', async () => {
  let next = '';
  const go = (_: unknown, __: unknown, to: string) => void (next = to);
  globals.history = { pushState: go, replaceState: go };
  globals.dispatchEvent = () => true;
  globals.scrollTo = () => {};
  const press = () => {
    const found = buttons.filter((b) => words(b.children).trim() === FILTER);
    assert.equal(found.length, 1, `buttons "${FILTER}": ${found.length}`);
    found[0]!.onClick?.({ preventDefault() {} });
    return new URL(next, 'http://localhost').searchParams.get('key');
  };
  await list('/issues', { checkKeys: true });
  assert.equal(press(), 'active');
  await list('/issues?key=active', { checkKeys: true });
  assert.equal(press(), null);
});

test('K16 the score explains a key that still works', () => {
  const explain = (over: object) => explainScore({ severity: 'high', ...over } as never);
  const label = 'The key still works';
  const active = explain({ keyCheck: { status: 'active' } });
  assert.deepEqual(active.lines.filter((l) => l.label === label), [{ label, value: '+300' }]);
  assert.equal(active.total, 840);
  assert.equal(explain({ cvss: 10, kev: true, keyCheck: { status: 'active' } }).total, 1000);
  for (const other of [{ keyCheck: { status: 'refused' } }, {}]) {
    assert.ok(!explain(other).lines.some((l) => l.label === label));
    assert.equal(explain(other).total, 540);
  }
});

test('K16 the feature flag says that keys are sent to who issued them', async () => {
  answers['/sla'] = { critical: 7, high: 30, medium: 90, low: 180 };
  answers['/stale-projects'] = { days: 14 };
  for (const on of [true, false]) {
    answers['/features'] = { checkKeys: on, slackConfigured: false };
    const html = await render('/settings/features', '/src/pages/settings/FeatureFlags.tsx', 'FeatureFlags');
    const card = html.split('<section').find((s) => s.includes('<h3>What scans on the server look for</h3>'));
    assert.ok(card, 'the group is missing');
    const label = card.split('<label').find((s) => s.includes('Check leaked keys'));
    assert.ok(label, 'no flag "Check leaked keys" in the group');
    assert.match(text(`<${label}`), /\b(send|sends|sent)\b/i);
    assert.equal(/<input[^>]* checked=""/.test(label), on, 'its switch does not show checkKeys');
  }
});
