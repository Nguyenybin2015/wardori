// Tests of docs/specs/secrets-in-history.md. Vite compiles the pages, and they
// are rendered to HTML with fixed answers of the API.
import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { createServer, type ViteDevServer } from 'vite';

const answers: Record<string, unknown> = {};
(globalThis as Record<string, unknown>).__answer = (path: string | null) => ({ data: answers[(path ?? '').split('?')[0]!], loading: false, reload() {}, setData() {} });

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

/** Renders a component of a page and returns its text, with one space between elements. */
async function render(file: string, component: string, props: object = {}): Promise<string> {
  const { createElement } = await import('react');
  const { renderToStaticMarkup } = await import('react-dom/server');
  const page = await vite.ssrLoadModule(file);
  const { SessionCtx } = await vite.ssrLoadModule('/src/session.ts');
  const session = { user: { id: 1, email: 'a@example.com', role: 'admin', features: {} }, logout() {}, reload() {} };
  return renderToStaticMarkup(createElement(SessionCtx.Provider, { value: session }, createElement(page[component], props)));
}
const text = (html: string) => html.replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ');

const issue = (commit?: string) => ({
  id: 7, projectId: 1, projectName: 'app', environment: '', canTriage: true, status: 'open', firstSeen: '2026-12-01T00:00:00Z', lastSeen: '2026-12-01T00:00:00Z',
  fixedAt: null, ignoreUntil: null, ignoredBy: '', owner: null, ticket: null, dueAt: null, overdue: false, kind: 'secret', ruleId: 'github-pat', title: 'A title',
  severity: 'high', location: { file: 'src/a.py', startLine: 3, commit }, sources: ['gitleaks-history'], score: 540, ticketTargets: [], history: [],
});
const COMMIT = 'abc1234def5678900000000000000000000000ff';

test('H21 the feature flag is in the group of what server scans look for', async () => {
  answers['/features'] = { scanSecretHistory: true, slackConfigured: false };
  const html = await render('/src/pages/settings/FeatureFlags.tsx', 'FeatureFlags');
  const card = html.split('<section').find((s) => s.includes('<h3>What scans on the server look for</h3>'));
  assert.ok(card, 'the group is missing');
  const label = card.split('<label').find((s) => text(`<${s}`).includes('Secrets in git history'));
  assert.ok(label, 'no flag "Secrets in git history" in the group');
  assert.match(label, /<input[^>]* checked=""/, 'its switch does not show scanSecretHistory');
});

test('H21 the page of an issue shows the commit next to the location', async () => {
  answers['/findings/7'] = issue(COMMIT);
  assert.match(text(await render('/src/pages/Issue.tsx', 'IssuePage', { id: '7' })), /src\/a\.py:3 ?\(commit abc1234\)/);
  answers['/findings/7'] = issue();
  assert.doesNotMatch(text(await render('/src/pages/Issue.tsx', 'IssuePage', { id: '7' })), /\(commit/);
});

test('H21 the list of issues shows the commit next to the location', async () => {
  answers['/projects'] = [];
  answers['/findings'] = { items: [issue(COMMIT)], total: 1 };
  assert.match(text(await render('/src/pages/Issues.tsx', 'IssueList')), /src\/a\.py:3 ?\(commit abc1234\)/);
  answers['/findings'] = { items: [issue()], total: 1 };
  const plain = text(await render('/src/pages/Issues.tsx', 'IssueList'));
  assert.match(plain, /src\/a\.py:3/);
  assert.doesNotMatch(plain, /\(commit/);
});
