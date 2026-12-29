// Tests of docs/specs/package-usage.md. Vite compiles the page of an issue, and it is rendered to HTML with fixed answers of the API.
import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { createServer, type ViteDevServer } from 'vite';

const globals = globalThis as Record<string, any>;
const answers: Record<string, unknown> = {};
globals.__answer = (path: string | null) => ({ data: answers[(path ?? '').split('?')[0]!], loading: false, reload() {}, setData() {} });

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

interface Use { name?: string; file: string; line: number; inAdvisory?: boolean }

/** The HTML of the page of an issue with these uses. */
async function page(uses?: Use[]): Promise<string> {
  answers['/findings/7'] = {
    id: 7, projectId: 1, projectName: 'app', environment: '', canTriage: true, status: 'open', firstSeen: '2026-12-01T00:00:00Z', lastSeen: '2026-12-01T00:00:00Z',
    fixedAt: null, ignoreUntil: null, ignoredBy: '', owner: null, ticket: null, dueAt: null, overdue: false, kind: 'sca', ruleId: 'CVE-2026-0001', title: 'A title',
    severity: 'high', location: { file: 'package-lock.json' }, sources: ['osv-scanner'], score: 540, reachability: 'imported', ticketTargets: [], history: [],
    package: { name: 'jsonwebtoken', version: '8.0.0', ecosystem: 'npm', direct: true, dev: false }, ...(uses && { uses }),
  };
  const { createElement } = await import('react');
  const { renderToStaticMarkup } = await import('react-dom/server');
  const { IssuePage } = await vite.ssrLoadModule('/src/pages/Issue.tsx');
  const { SessionCtx } = await vite.ssrLoadModule('/src/session.ts');
  const { Router } = await vite.ssrLoadModule('/src/router.tsx');
  globals.location = { pathname: '/issues/7', search: '', hash: '', origin: 'http://localhost' };
  const session = { user: { id: 1, email: 'a@example.com', role: 'admin', features: {} }, logout() {}, reload() {} };
  return renderToStaticMarkup(createElement(SessionCtx.Provider, { value: session }, createElement(Router, null, createElement(IssuePage, { id: '7' }))));
}

const TITLE = 'Used in your code';
const NAMED = 'Named in the advisory';
const NOTE = 'Wardori does not know which function is vulnerable. Compare these names with the advisory.';
const text = (html: string) => html.replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').trim();
/** Without spaces, so that it does not matter which elements a name, a file and a line are in. */
const dense = (html: string) => html.replace(/<[^>]*>/g, '').replace(/\s+/g, '');

/** The HTML between the heading of the section and the next heading. */
async function section(uses: Use[]): Promise<string> {
  const html = await page(uses);
  const found = html.split(/<h[1-6]\b[^>]*>/).filter((s) => text(s.split(/<\/h[1-6]>/)[0]!) === TITLE);
  assert.equal(found.length, 1, `sections "${TITLE}"`);
  return found[0]!.slice(found[0]!.search(/<\/h[1-6]>/));
}

test('U10 the page of an issue lists what is used', async () => {
  const html = await section([
    { name: 'verify', file: 'src/a.js', line: 12, inAdvisory: true },
    { name: 'sign', file: 'src/b.js', line: 3 },
  ]);
  const at = ['src/a.js:12', 'src/b.js:3'].map((where) => dense(html).indexOf(where));
  assert.ok(at[0]! >= 0 && at[1]! > at[0]!, `places in ${text(html)}`);
  assert.match(text(html), /\bverify\b.*\bsign\b/);
  assert.equal(text(html).split(NAMED).length - 1, 1, `labels "${NAMED}" in ${text(html)}`);
  assert.doesNotMatch(text(html), /\bImported\b/);
});

test('U10 only a name of the advisory has the label', async () => {
  assert.ok(text(await section([{ name: 'verify', file: 'src/a.js', line: 12, inAdvisory: true }])).includes(NAMED));
  assert.ok(!text(await section([{ name: 'verify', file: 'src/a.js', line: 12 }])).includes(NAMED));
});

test('U10 an import without a name', async () => {
  const html = await section([{ file: 'src/a.js', line: 1 }]);
  assert.match(text(html), /\bImported\b/);
  assert.ok(dense(html).includes('src/a.js:1'), text(html));
  assert.ok(!text(html).includes(NAMED));
});

test('U10 a note below the list says what Wardori does not know', async () => {
  const html = text(await section([{ name: 'verify', file: 'src/a.js', line: 12 }]));
  assert.ok(html.includes(NOTE), html);
  assert.ok(html.indexOf(NOTE) > html.indexOf('verify'), 'the note is not below the list');
});

test('U10 no section without uses', async () => {
  for (const uses of [undefined, []]) {
    const html = text(await page(uses));
    assert.match(html, /A title/);
    assert.ok(!html.includes(TITLE) && !html.includes(NOTE), `uses ${JSON.stringify(uses)}`);
  }
});
