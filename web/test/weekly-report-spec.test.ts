// Vite compiles the pages, and they are rendered to HTML at a URL, with fixed answers of the API.
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { after, before, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { createServer, type ViteDevServer } from 'vite';

const globals = globalThis as Record<string, any>;
const answers: Record<string, unknown> = {};
globals.__answer = (path: string | null) => ({ data: answers[(path ?? '').split('?')[0]!], loading: false, reload() {}, setData() {} });

// The elements of the last page, so that a test can press them: a page that is rendered to HTML has no events.
interface Props { [name: string]: any; children?: unknown }
let made: { type: unknown; props: Props }[] = [];
const require = createRequire(import.meta.url);
for (const [name, fns] of [['react/jsx-runtime', ['jsx', 'jsxs']], ['react/jsx-dev-runtime', ['jsxDEV']]] as const) {
  const runtime = require(name);
  for (const fn of fns) {
    const real = runtime[fn];
    runtime[fn] = (type: unknown, props: Props, ...rest: unknown[]) => {
      if (typeof type === 'string') made.push({ type, props });
      return real(type, props, ...rest);
    };
  }
}

const words = (node: any): string =>
  Array.isArray(node) ? node.map(words).join('') : typeof node === 'string' || typeof node === 'number' ? String(node) : node?.props ? words(node.props.children) : '';
/** The props of all elements below a node. */
const below = (node: any): Props[] => (Array.isArray(node) ? node.flatMap(below) : node?.props ? [node.props, ...below(node.props.children)] : []);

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
async function render(url: string, file: string, component: string, features: Record<string, boolean> = {}): Promise<string> {
  const { createElement } = await import('react');
  const { renderToStaticMarkup } = await import('react-dom/server');
  const page = await vite.ssrLoadModule(file);
  const { SessionCtx } = await vite.ssrLoadModule('/src/session.ts');
  const { Router } = await vite.ssrLoadModule('/src/router.tsx');
  const { pathname, search, hash, origin } = new URL(url, 'http://localhost');
  globals.location = { pathname, search, hash, origin };
  made = [];
  const session = { user: { id: 1, email: 'a@example.com', role: 'admin', features }, logout() {}, reload() {} };
  return renderToStaticMarkup(createElement(SessionCtx.Provider, { value: session }, createElement(Router, null, createElement(page[component]))));
}
const text = (html: string) => html.replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').trim();

const settings = async (weeklyReport: boolean, slackConfigured: boolean) => {
  answers['/sla'] = { critical: 7, high: 30, medium: 90, low: 180 };
  answers['/stale-projects'] = { days: 14 };
  answers['/report-schedule'] = { day: 3, hour: 17 };
  answers['/features'] = { weeklyReport, slackConfigured };
  return render('/settings/features', '/src/pages/settings/FeatureFlags.tsx', 'FeatureFlags', { weeklyReport });
};

test('W10 the weekly report is a flag in the Slack group', async () => {
  for (const on of [true, false]) {
    for (const configured of [true, false]) {
      const html = await settings(on, configured);
      const card = html.split('<section').find((s) => s.includes('<h3>Slack</h3>'));
      assert.ok(card, 'the group is missing');
      const label = card.split('<label').find((s) => text(`<${s}`).includes('Weekly report'));
      assert.ok(label, 'no flag "Weekly report" in the group');
      assert.equal(/<input[^>]* checked=""/.test(label), on, 'its switch does not show weeklyReport');
      assert.equal(label.includes('Nothing is sent until WARDORI_SLACK_WEBHOOK is set on the server.'), !configured, `warning with slackConfigured ${configured}`);
    }
  }
});

test('W10 the form has the day and the hour of the report', async () => {
  for (const on of [true, false]) {
    const html = await settings(on, true);
    const card = html.split(/<(?=form|section)/).find((s) => s.includes('When the weekly report is sent'));
    assert.ok(card, `no form "When the weekly report is sent" with the flag ${on}`);
    const days = [...card.matchAll(/<option\b([^>]*)>([^<]*day)<\/option>/g)];
    assert.deepEqual(days.map((d) => d[2]), ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday']);
    assert.deepEqual(days.map((d) => /value="(\d)"/.exec(d[1]!)?.[1]), ['1', '2', '3', '4', '5', '6', '7']);
    assert.deepEqual(days.filter((d) => d[1]!.includes('selected')).map((d) => d[2]), ['Wednesday']);
    const hour = [...card.matchAll(/<(?:input|option)\b[^>]*>/g)].map((m) => m[0]).filter((e) => e.includes('value="17"') && (e.startsWith('<input') || e.includes('selected')));
    assert.equal(hour.length, 1, 'the hour is not shown');
    assert.match(text(card), /\bUTC\b/);
    assert.match(card, /<button\b[^>]*>\s*Save\s*<\/button>/);
  }
});

test('W10 one report can be sent now while the flag is on and Slack is set up', async () => {
  for (const [on, configured] of [[true, true], [true, false], [false, true], [false, false]] as const) {
    await settings(on, configured);
    const found = made.filter((e) => e.type === 'button' && words(e.props.children).trim() === 'Send one now');
    assert.equal(found.length, on && configured ? 1 : 0, `buttons with weeklyReport ${on} and slackConfigured ${configured}`);
  }
});

const PERIODS = [7, 30, 90];
const overview = async (url: string, exporting: boolean) => {
  answers['/environments'] = [{ name: 'production' }];
  answers['/overview'] = {
    projects: 2, staleProjects: 0, open: { critical: 1, high: 2, medium: 0, low: 0, unknown: 0 }, byKind: {}, kev: 0, fixable: 0, fixedLast30d: 0, mttrDays: null, trend: [], topProjects: [],
  };
  return text(await render(url, '/src/pages/Overview.tsx', 'OverviewPage', { export: exporting }));
};
/** The buttons and links that download a report. */
const choice = (days: number) => made.filter((e) => (e.type === 'button' || e.type === 'a') && words(e.props.children).trim() === `${days} days`);

test('W11 the overview has the report while the export flag is on', async () => {
  assert.match(await overview('/', true), /Download report/);
  for (const days of PERIODS) assert.equal(choice(days).length, 1, `choices "${days} days"`);
  assert.doesNotMatch(await overview('/', false), /Download report/);
  for (const days of PERIODS) assert.equal(choice(days).length, 0, `flag off: choices "${days} days"`);
});

/** Presses a choice and returns the address that it asks for. */
async function press(days: number): Promise<URL> {
  const [found] = choice(days);
  assert.ok(found, `no choice "${days} days"`);
  let asked: string | undefined = found.type === 'a' ? found.props.href : undefined;
  const { fetch, FormData } = globals;
  globals.fetch = (url: string) => {
    asked = url;
    return new Promise(() => {}); // no answer, so nothing is saved
  };
  globals.FormData = class {
    form: Props;
    constructor(form: Props) {
      this.form = form;
    }
    get(name: string) {
      const field = below(this.form.children).find((p) => p.name === name);
      return field ? String(field.value ?? field.defaultValue) : null;
    }
  };
  try {
    const event = { preventDefault() {}, currentTarget: found.props };
    if (found.props.onClick) found.props.onClick(event);
    else if (!asked) {
      const form = made.find((e) => e.type === 'form' && below(e.props.children).includes(found.props));
      form?.props.onSubmit?.({ ...event, currentTarget: form.props });
    }
    await new Promise((done) => setImmediate(done));
  } finally {
    Object.assign(globals, { fetch, FormData });
  }
  assert.ok(asked, `"${days} days" asks for nothing`);
  return new URL(asked, 'http://localhost');
}

test('W11 the report keeps the environment', async () => {
  for (const [url, environment] of [['/', null], ['/?environment=production', 'production'], ['/?environment=-', '-']] as const) {
    for (const days of PERIODS) {
      await overview(url, true);
      const to = await press(days);
      assert.equal(to.pathname, '/api/report');
      assert.equal(to.searchParams.get('days'), String(days));
      assert.equal(to.searchParams.get('environment'), environment);
    }
  }
});
