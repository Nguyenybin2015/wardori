// Tests of docs/specs/ai-triage.md, B14 and B15. Vite compiles the pages, and they are rendered to HTML with fixed answers of the API.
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

async function render(url: string, file: string, component: string, props: Record<string, unknown>, aiTriage: boolean): Promise<string> {
  const { createElement } = await import('react');
  const { renderToStaticMarkup } = await import('react-dom/server');
  const page = await vite.ssrLoadModule(file);
  const { SessionCtx } = await vite.ssrLoadModule('/src/session.ts');
  const { Router } = await vite.ssrLoadModule('/src/router.tsx');
  globals.location = { pathname: url, search: '', hash: '', origin: 'http://localhost' };
  const session = { user: { id: 1, email: 'a@example.com', role: 'admin', features: { aiTriage } }, logout() {}, reload() {} };
  return renderToStaticMarkup(createElement(SessionCtx.Provider, { value: session }, createElement(Router, null, createElement(page[component], props))));
}
const text = (html: string) =>
  html.replace(/<[^>]*>/g, ' ').replace(/&#x27;/g, "'").replace(/&quot;/g, '"').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&').replace(/\s+/g, ' ').trim();

// ---- B14: the settings

const settingsPage = (tab: string, on: boolean) => render(`/settings/${tab}`, '/src/pages/settings/Settings.tsx', 'SettingsPage', { tab }, on);

/** The page behind the link "AI triage" in the settings. */
async function aiSettings(on: boolean, more: Record<string, unknown> = {}): Promise<string> {
  answers['/ai'] = {
    available: true, configured: true, keySet: true, model: 'claude-sonnet-5-6', dailyLimit: 50, usedToday: 3,
    models: ['claude-opus-5-6', 'claude-opus-5-5', 'claude-sonnet-5-6', 'claude-haiku-5-5'], ...more,
  };
  const tab = (await settingsPage('account', on)).match(/<a\b[^>]*href="\/settings\/([^"]+)"[^>]*>\s*AI triage\s*<\/a>/)?.[1];
  assert.ok(tab, 'the settings have no link "AI triage"');
  return settingsPage(tab, on);
}

test('B14 the settings show the model, the limit and what was used', async () => {
  const html = await aiSettings(true);
  assert.match(text(html), /Used today: 3 of 50\b/);
  assert.match(text(html), /Anthropic/);
  assert.match(html, /<input\b[^>]*type="password"/);
  for (const model of ['claude-opus-5-6', 'claude-opus-5-5', 'claude-sonnet-5-6', 'claude-haiku-5-5']) assert.match(html, new RegExp(`<option\\b[^>]*value="${model}"`));
  assert.match(html, /<option\b(?=[^>]*value="claude-sonnet-5-6")(?=[^>]*selected)/);
  assert.match(html, /<input\b[^>]*value="50"/);
  assert.match(html, /<button\b[^>]*>\s*Save\s*<\/button>/);
  assert.match(html, /<button\b[^>]*>\s*Remove key\s*<\/button>/);
});

test('B14 there is no key to remove before one is stored', async () => {
  const html = await aiSettings(true, { configured: false, keySet: false, model: 'claude-opus-5-6', usedToday: 0 });
  assert.match(html, /<input\b[^>]*type="password"/);
  assert.doesNotMatch(text(html), /Remove key/);
});

test('B14 a note says that the feature is turned off', async () => {
  const note = /turned off\..*Feature flags/;
  const off = text(await aiSettings(false)).replace(/^.*?Audit log/, ''); // without the menu
  assert.match(off, note);
  assert.match(off, /Used today: 3 of 50\b/);
  assert.doesNotMatch(text(await aiSettings(true)).replace(/^.*?Audit log/, ''), note);
});

// ---- B15: the page of an issue

const TITLE = 'AI suggestion';
const SENDS = 'Sends the details of this issue, including the code shown here, to Anthropic.';
const WRONG = 'AI can be wrong. Nothing changes until a person decides.';
const CHANGED = 'The issue has changed since.';
const suggestion = {
  verdict: 'likely_real', reason: 'User input reaches the query.', checks: ['Is the route public?', 'Is the input checked?'],
  model: 'claude-opus-5-5', createdBy: 'max@example.com', createdAt: '2026-12-28T10:00:00Z', outdated: false,
};

function issuePage(more: { suggestion: typeof suggestion | null; canSuggest: boolean }): Promise<string> {
  answers['/findings/7'] = {
    id: 7, projectId: 1, projectName: 'app', environment: '', canTriage: true, status: 'open', firstSeen: '2026-12-01T00:00:00Z', lastSeen: '2026-12-01T00:00:00Z',
    fixedAt: null, ignoreUntil: null, ignoredBy: '', owner: null, ticket: null, dueAt: null, overdue: false, kind: 'code', ruleId: 'sql-injection', title: 'A title',
    severity: 'high', location: { file: 'src/a.js', startLine: 3, snippet: 'query(input)' }, sources: ['opengrep'], score: 540, ticketTargets: [], history: [], ...more,
  };
  return render('/issues/7', '/src/pages/Issue.tsx', 'IssuePage', { id: '7' }, true);
}

test('B15 no section without a suggestion or the right to ask', async () => {
  const html = text(await issuePage({ suggestion: null, canSuggest: false }));
  assert.match(html, /A title/);
  for (const s of [TITLE, SENDS, 'Ask AI']) assert.ok(!html.includes(s), s);
});

test('B15 asking for the first time', async () => {
  const html = await issuePage({ suggestion: null, canSuggest: true });
  assert.ok(text(html).includes(TITLE));
  assert.ok(text(html).includes(SENDS));
  assert.match(html, /<button\b[^>]*>\s*Ask AI\s*<\/button>/);
  assert.ok(!text(html).includes('Ask again'));
});

test('B15 a suggestion, for somebody who may not ask', async () => {
  const html = text(await issuePage({ suggestion, canSuggest: false }));
  for (const s of [TITLE, 'Likely a real problem', suggestion.reason, 'Check first', ...suggestion.checks, 'claude-opus-5-5', 'max@example.com', WRONG]) assert.ok(html.includes(s), s);
  for (const s of ['Ask AI', 'Ask again', SENDS, CHANGED]) assert.ok(!html.includes(s), s);
});

test('B15 every verdict has a label, and one can ask again', async () => {
  for (const [verdict, label] of [['likely_real', 'Likely a real problem'], ['likely_not_a_problem', 'Likely not a problem'], ['unclear', 'Unclear']]) {
    const html = await issuePage({ suggestion: { ...suggestion, verdict: verdict! }, canSuggest: true });
    assert.ok(text(html).includes(label!), label);
    assert.match(html, /<button\b[^>]*>\s*Ask again\s*<\/button>/);
    assert.ok(text(html).includes(SENDS) && !text(html).includes('Ask AI'));
  }
});

test('B15 an outdated suggestion', async () => {
  const html = text(await issuePage({ suggestion: { ...suggestion, outdated: true }, canSuggest: true }));
  assert.ok(html.includes(CHANGED) && html.includes(WRONG), html);
});

test('B15 what the AI wrote is plain text', async () => {
  const bad = '<img src=x> **bold** [link](https://evil.example)';
  const html = await issuePage({ suggestion: { ...suggestion, reason: bad, checks: [bad] }, canSuggest: true });
  assert.ok(!html.includes('<img src=x') && !html.includes('href="https://evil.example'));
  assert.equal(text(html).split(bad).length - 1, 2, 'the reason and the check, as they were written');
});
