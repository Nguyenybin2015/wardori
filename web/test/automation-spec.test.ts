import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { createServer, type ViteDevServer } from 'vite';

const globals = globalThis as Record<string, any>;
const answers: Record<string, unknown> = {};
globals.__answer = (path: string | null) => ({ data: path ? answers[path.split('?')[0]!] : undefined, loading: false, reload() {}, setData() {} });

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

async function render(url: string, file: string, component: string, props: Record<string, unknown> = {}, features: Record<string, boolean> = {}): Promise<string> {
  const { createElement } = await import('react');
  const { renderToStaticMarkup } = await import('react-dom/server');
  const page = await vite.ssrLoadModule(file);
  const { SessionCtx } = await vite.ssrLoadModule('/src/session.ts');
  const { Router } = await vite.ssrLoadModule('/src/router.tsx');
  const { pathname, search, hash, origin } = new URL(url, 'http://localhost');
  globals.location = { pathname, search, hash, origin };
  const session = { user: { id: 1, email: 'a@example.com', role: 'admin', features }, logout() {}, reload() {} };
  return renderToStaticMarkup(createElement(SessionCtx.Provider, { value: session }, createElement(Router, null, createElement(page[component], props))));
}
const text = (html: string) => html.replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').trim();

test('A20 ruleText matches the specification example and all options', async () => {
  const { ruleText } = await vite.ssrLoadModule('/src/rules.ts');
  assert.equal(
    ruleText({
      action: { type: 'ignore', reason: 'low risk', days: 30 },
      conditions: {
        severities: ['low', 'medium'],
        kinds: ['sca'],
        environment: null,
        project: 'shop-*',
        only: ['notImported', 'noFix'],
      },
    }),
    'Ignore for 30 days: low or medium, dependency, in projects shop-*, only when not imported and no fix',
  );
  assert.equal(
    ruleText({
      action: { type: 'ignore', reason: 'one day', days: 1 },
      conditions: { environment: '', package: 'lodash', issue: 'CVE-2024-*' },
    }),
    'Ignore for 1 day: without environment, for package lodash, for issues CVE-2024-*',
  );
  assert.equal(
    ruleText({
      action: { type: 'ticket', target: 'jira' },
      conditions: { severities: ['critical'], environment: 'production', only: ['kev'] },
    }),
    'Create a ticket in Jira: critical, in production, only when known exploited',
  );
  assert.equal(
    ruleText({
      action: { type: 'ticket', target: 'webhook' },
      conditions: { kinds: ['secret'], project: 'api', package: '@scope/*' },
    }),
    'Send a ticket to the webhook: secret, in project api, for packages @scope/*',
  );
  assert.equal(
    ruleText({
      action: { type: 'ignore', reason: 'dev', days: 14 },
      conditions: { severities: ['low', 'medium', 'high'], only: ['fixable', 'dev', 'test', 'imported', 'lowEpss'] },
    }),
    'Ignore for 14 days: low, medium or high, only when fix available, development only, test code, imported and low EPSS',
  );
});

test('A18 FeatureFlags lists automation rules under Working with issues', async () => {
  answers['/sla'] = { critical: 7, high: 30, medium: 90, low: 180 };
  answers['/stale-projects'] = { days: 14 };
  answers['/report-schedule'] = { day: 1, hour: 8 };
  answers['/features'] = { automation: false, slackConfigured: false };
  const html = await render('/settings/feature-flags', '/src/pages/settings/FeatureFlags.tsx', 'FeatureFlags', {}, { automation: false });
  const card = html.split('<section').find((s) => s.includes('<h3>Working with issues</h3>'));
  assert.ok(card, 'Working with issues section missing');
  assert.match(text(card), /Automation rules/);
});

test('A18 Settings shows Automation tab and renders off/on states', async () => {
  const offHtml = await render('/settings/automation', '/src/pages/settings/Settings.tsx', 'SettingsPage', { tab: 'automation' }, { automation: false });
  assert.match(offHtml, /href="\/settings\/automation"/);
  assert.match(offHtml, /href="\/settings\/feature-flags"/);
  assert.match(text(offHtml), /Automation rules are turned off/);

  answers['/automation/rules'] = [
    {
      id: 1,
      name: 'Unused noise',
      enabled: true,
      action: { type: 'ignore', reason: 'not used', days: 30 },
      conditions: { severities: ['low', 'medium'], kinds: ['sca'], environment: null, project: 'shop-*', only: ['notImported', 'noFix'] },
      createdAt: '2026-12-20T00:00:00Z',
      createdBy: 'a@example.com',
      ignoring: 4,
      waiting: 0,
      lastError: '',
      lastErrorAt: null,
    },
    {
      id: 2,
      name: 'Jira alerts',
      enabled: false,
      action: { type: 'ticket', target: 'jira' },
      conditions: { severities: ['critical'], environment: 'production' },
      createdAt: '2026-12-21T00:00:00Z',
      createdBy: 'a@example.com',
      ignoring: 0,
      waiting: 2,
      lastError: 'Jira refused the ticket (status 401)',
      lastErrorAt: '2026-12-28T00:00:00Z',
    },
  ];
  const onHtml = await render('/settings/automation', '/src/pages/settings/Automation.tsx', 'Automation', {}, { automation: true });
  const t = text(onHtml);
  assert.match(t, /Unused noise/);
  assert.match(t, /Ignore for 30 days: low or medium, dependency, in projects shop-\*, only when not imported and no fix/);
  assert.match(t, /4 issues ignored/);
  assert.match(t, /Jira alerts/);
  assert.match(t, /Disabled/);
  assert.match(t, /2 tickets waiting/);
  assert.match(t, /Jira refused the ticket \(status 401\)/);
  assert.match(t, /Turn off/);
  assert.match(t, /Turn on/);
});

test('A19 Issue page and Issues list show rule-ignored notice and Rule owner', async () => {
  const issue = {
    id: 42,
    projectId: 1,
    projectName: 'shop',
    environment: 'production',
    canTriage: true,
    status: 'ignored',
    firstSeen: '2026-12-01T00:00:00Z',
    lastSeen: '2026-12-28T00:00:00Z',
    fixedAt: null,
    ignoreUntil: '2027-01-20T00:00:00Z',
    ignoredBy: 'rule',
    ignoreReason: 'low noise',
    owner: null,
    ticket: null,
    dueAt: null,
    overdue: false,
    kind: 'sca',
    ruleId: 'CVE-2026-0001',
    title: 'Sample issue',
    severity: 'low',
    location: { file: 'package-lock.json' },
    sources: ['trivy'],
    score: 120,
    ticketTargets: [],
    history: [],
  };
  answers['/findings/42'] = issue;
  const detailHtml = await render('/issues/42', '/src/pages/Issue.tsx', 'IssuePage', { id: '42' }, { ignoreIssues: true, riskOwner: true });
  assert.match(text(detailHtml), /A rule of your organisation ignores it\./);
  assert.match(detailHtml, />Reopen</);

  answers['/projects'] = [];
  answers['/findings'] = { total: 1, items: [issue] };
  const listHtml = await render('/issues?status=ignored', '/src/pages/Issues.tsx', 'IssuesPage', {}, { riskOwner: true });
  assert.match(listHtml, />Rule</);
});
