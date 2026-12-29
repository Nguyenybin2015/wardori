import { useState, type FormEvent, type ReactNode } from 'react';
import { api, useApi, type JiraConfig, type TrackerConfig } from '../../api';
import { Link } from '../../router';
import { useFlag } from '../../session';
import { Confirm, Copy, ErrorBox, Field, Icon, Load, useSubmit } from '../../ui';

export function Tickets() {
  const jira = useApi<JiraConfig>('/jira');
  const gitlab = useApi<TrackerConfig>('/trackers/gitlab');
  const redmine = useApi<TrackerConfig>('/trackers/redmine');
  const webhook = useApi<TrackerConfig>('/trackers/webhook');
  const [removed, setRemoved] = useState({ jira: 0, gitlab: 0, redmine: 0, webhook: 0 }); // a new key empties the form
  const on = useFlag('tickets');
  return (
    <>
      <p className="intro">
        Members create a ticket from the page of an issue. The ticket has the title, the description, the advice and a link to Wardori, but no code. Wardori does not follow what happens to it afterwards.
      </p>
      {!on && (
        <div className="notice">
          <Icon name="skip" />
          <p>
            Tickets are turned off. You can set them up here first, then turn them on under <Link to="/settings/feature-flags">Feature flags</Link>.
          </p>
        </div>
      )}
      <Load of={jira} rows={5}>
        {(c) => <JiraForm key={removed.jira} c={c} onSaved={jira.setData} onRemoved={(next) => { jira.setData(next); setRemoved((r) => ({ ...r, jira: r.jira + 1 })); }} />}
      </Load>
      <Load of={gitlab} rows={4}>
        {(c) => <TrackerForm key={removed.gitlab} t={GITLAB} c={c} onSaved={gitlab.setData} onRemoved={(next) => { gitlab.setData(next); setRemoved((r) => ({ ...r, gitlab: r.gitlab + 1 })); }} />}
      </Load>
      <Load of={redmine} rows={4}>
        {(c) => <TrackerForm key={removed.redmine} t={REDMINE} c={c} onSaved={redmine.setData} onRemoved={(next) => { redmine.setData(next); setRemoved((r) => ({ ...r, redmine: r.redmine + 1 })); }} />}
      </Load>
      <Load of={webhook} rows={4}>
        {(c) => <TrackerForm key={removed.webhook} t={WEBHOOK} c={c} onSaved={webhook.setData} onRemoved={(next) => { webhook.setData(next); setRemoved((r) => ({ ...r, webhook: r.webhook + 1 })); }} />}
      </Load>
      <section className="card">
        <h3>GitHub Issues</h3>
        <ol className="steps">
          <li>
            Create a GitHub token that can read metadata and write issues, for the repositories you choose. Set it on the server as <code>WARDORI_ISSUES_TOKEN</code>. It is never the token that clones repositories.
          </li>
          <li>On the page of a project, choose “Allow GitHub issues”. This needs the member role in the whole organisation.</li>
        </ol>
        <p className="muted">Only private repositories get issues. In a public one, everybody could read about the vulnerability.</p>
      </section>
    </>
  );
}

function JiraForm({ c, onSaved, onRemoved }: { c: JiraConfig; onSaved: (c: JiraConfig) => void; onRemoved: (c: JiraConfig) => void }) {
  const [v, setV] = useState({ site: c.site, email: c.email, token: '', projectKey: c.projectKey, issueType: c.issueType || 'Bug' });
  const [saved, setSaved] = useState(false);
  const set = (k: keyof typeof v, value: string) => {
    setSaved(false);
    setV((x) => ({ ...x, [k]: value }));
  };
  const moved = v.site.trim().replace(/\/$/, '') !== c.site || v.email.trim() !== c.email;
  const needToken = !c.tokenSet || moved;
  const { busy, error, onSubmit } = useSubmit(async () => {
    setSaved(false);
    const { token, ...rest } = v;
    const next = await api<JiraConfig>('/jira', { method: 'PUT', body: { ...rest, ...(token && { token }) } });
    onSaved(next);
    setV({ site: next.site, email: next.email, token: '', projectKey: next.projectKey, issueType: next.issueType });
    setSaved(true);
  });
  return (
    <SettingsForm name="Jira" title="Jira Cloud" path="/jira" {...{ c, busy, error, saved, onSubmit, onRemoved }}>
      <Field label="Address">
        {(id) => <input id={id} type="url" required pattern="https://.+" title="An address that starts with https://" placeholder="https://example.atlassian.net" value={v.site} onChange={(e) => set('site', e.target.value)} autoComplete="off" />}
      </Field>
      <div className="pair">
        <Field label="Email of the Jira account" hint="Tickets are created in its name.">
          {(id, h) => <input id={id} type="email" required maxLength={320} value={v.email} onChange={(e) => set('email', e.target.value)} aria-describedby={h} autoComplete="off" />}
        </Field>
        <Field label="API token" hint={!c.tokenSet ? 'Stored encrypted. It is never shown again.' : moved ? 'A new address or email needs the token again.' : 'A token is stored and is never shown. Leave empty to keep it.'}>
          {(id, h) => <input id={id} type="password" required={needToken} maxLength={2000} value={v.token} placeholder={needToken ? '' : 'Stored'} onChange={(e) => set('token', e.target.value)} aria-describedby={h} autoComplete="new-password" />}
        </Field>
      </div>
      <div className="pair">
        <Field label="Project key" hint="The letters before the number of a ticket, such as ABC in ABC-12.">
          {(id, h) => <input id={id} required pattern="[A-Z][A-Z0-9_]+" title="Capital letters, digits and _" maxLength={31} value={v.projectKey} onChange={(e) => set('projectKey', e.target.value.toUpperCase())} aria-describedby={h} autoComplete="off" />}
        </Field>
        <Field label="Type of ticket" hint="As it is called in that project, such as Bug or Task.">
          {(id, h) => <input id={id} required maxLength={100} value={v.issueType} onChange={(e) => set('issueType', e.target.value)} aria-describedby={h} autoComplete="off" />}
        </Field>
      </div>
    </SettingsForm>
  );
}

interface Tracker {
  name: string;
  path: string;
  exact?: boolean; // the address counts to the last character
  site?: string;
  siteExample?: string;
  siteHint: string;
  project: string;
  projectExample: string;
  projectHint: string;
  projectMax: number;
  projectOptional?: boolean;
  token: string;
  tokenHint: string;
}
const GITLAB: Tracker = {
  name: 'GitLab',
  path: '/trackers/gitlab',
  site: 'https://gitlab.com',
  siteHint: 'gitlab.com or your own GitLab.',
  project: 'GitLab project',
  projectExample: 'group/project',
  projectHint: 'All tickets go there, as confidential issues. Public projects are refused.',
  projectMax: 500,
  token: 'Access token',
  tokenHint: 'A token of that project with the api scope. Stored encrypted and never shown again.',
};
const REDMINE: Tracker = {
  name: 'Redmine',
  path: '/trackers/redmine',
  siteExample: 'https://redmine.example.com',
  siteHint: 'Its REST API must be on, under Administration, Settings, API.',
  project: 'Redmine project',
  projectExample: 'security-team',
  projectHint: 'The identifier in its address. Tickets are private issues: people need a role that sees all issues. Public projects are refused.',
  projectMax: 100,
  token: 'API key',
  tokenHint: 'From the account page in Redmine. Stored encrypted and never shown again.',
};

const WEBHOOK: Tracker = {
  name: 'Webhook',
  path: '/trackers/webhook',
  exact: true,
  siteExample: 'https://hooks.example.com/tickets',
  siteHint: 'For any other tracker: n8n, Zapier or your own service. Wardori sends JSON there, signed as Standard Webhooks describes. Other administrators can see the address.',
  project: 'Links to tickets start with',
  projectExample: 'https://tickets.example.com/browse/',
  projectHint: 'Optional. When the webhook answers with a link that starts like this, the issue shows it.',
  projectMax: 500,
  projectOptional: true,
  token: 'Signing secret',
  tokenHint: 'Create one with: echo "whsec_$(openssl rand -base64 32)". The receiver needs it too. Stored encrypted and never shown again.',
};

function TrackerForm({ t, c, onSaved, onRemoved }: { t: Tracker; c: TrackerConfig; onSaved: (c: TrackerConfig) => void; onRemoved: (c: TrackerConfig) => void }) {
  const [v, setV] = useState({ site: c.site || t.site || '', project: c.project, token: '' });
  const [saved, setSaved] = useState(false);
  const set = (k: keyof typeof v, value: string) => {
    setSaved(false);
    setV((x) => ({ ...x, [k]: value }));
  };
  const moved = (t.exact ? v.site.trim() : v.site.trim().replace(/\/$/, '')) !== c.site;
  const needToken = !c.tokenSet || moved;
  const { busy, error, onSubmit } = useSubmit(async () => {
    setSaved(false);
    const { token, ...rest } = v;
    const next = await api<TrackerConfig>(t.path, { method: 'PUT', body: { ...rest, ...(token && { token }) } });
    onSaved(next);
    setV({ site: next.site, project: next.project, token: '' });
    setSaved(true);
  });
  return (
    <SettingsForm name={t.name} title={t.name} path={t.path} {...{ c, busy, error, saved, onSubmit, onRemoved }}>
      <Field label={`${t.name} address`} hint={t.siteHint}>
        {(id, h) => <input id={id} type="url" required pattern="https://.+" title="An address that starts with https://" placeholder={t.siteExample} value={v.site} onChange={(e) => set('site', e.target.value)} aria-describedby={h} autoComplete="off" />}
      </Field>
      <div className="pair">
        <Field label={t.project} hint={t.projectHint}>
          {(id, h) => <input id={id} required={!t.projectOptional} maxLength={t.projectMax} placeholder={t.projectExample} value={v.project} onChange={(e) => set('project', e.target.value)} aria-describedby={h} autoComplete="off" />}
        </Field>
        <Field label={t.token} hint={!c.tokenSet ? t.tokenHint : moved ? `A new address needs the ${t.token.toLowerCase().replace('api', 'API')} again.` : 'Stored, and never shown. Leave empty to keep it.'}>
          {(id, h) => <input id={id} type="password" required={needToken} maxLength={2000} value={v.token} placeholder={needToken ? '' : 'Stored'} onChange={(e) => set('token', e.target.value)} aria-describedby={h} autoComplete="new-password" />}
        </Field>
      </div>
    </SettingsForm>
  );
}

export function NoKey({ name, secret = `${name} token` }: { name: string; secret?: string }) {
  return (
    <div className="notice bad">
      <Icon name="issues" />
      <div>
        <p>
          <b>{name} cannot be used yet.</b> The server has no <code>WARDORI_SECRET_KEY</code>, which encrypts the {secret}. Create a key, set it on the server, keep a copy in a safe place, and restart:
        </p>
        <div className="cmd">
          <code>openssl rand -base64 32</code>
          <Copy text="openssl rand -base64 32" />
        </div>
      </div>
    </div>
  );
}

/** The settings of one tracker: what is missing, the fields, the result, and the buttons. */
function SettingsForm<T extends { available: boolean; configured: boolean }>(props: {
  name: string;
  title: string;
  path: string;
  c: T;
  busy: boolean;
  error: Error | null;
  saved: boolean;
  onSubmit: (e: FormEvent<HTMLFormElement>) => void;
  onRemoved: (c: T) => void;
  children: ReactNode;
}) {
  const { name, title, path, c, busy, error, saved, onSubmit, onRemoved, children } = props;
  const [removing, setRemoving] = useState(false);
  return (
    <>
      <form className="card" onSubmit={onSubmit}>
        <h3>{title}</h3>
        {!c.available && <NoKey name={name} />}
        <fieldset disabled={!c.available}>{children}</fieldset>
        {error && <ErrorBox error={error} />}
        <div role="status" className={saved ? 'state ok' : undefined}>
          {saved && (
            <>
              <Icon name="ok" />
              Saved. The first ticket shows whether {name === 'Webhook' ? 'the webhook' : name} accepts these settings.
            </>
          )}
        </div>
        <div className="row">
          <button className="btn primary" disabled={busy || !c.available}>
            {busy ? 'Saving…' : 'Save'}
          </button>
          {c.configured && (
            <button type="button" className="btn" onClick={() => setRemoving(true)}>
              Remove {name === 'Webhook' ? 'webhook' : name}
            </button>
          )}
        </div>
      </form>
      {removing && (
        <Confirm
          title={`Remove ${name === 'Webhook' ? 'the webhook' : name}?`}
          action="Remove"
          onClose={() => setRemoving(false)}
          onConfirm={async () => {
            await api(path, { method: 'DELETE' });
            onRemoved(await api<T>(path));
          }}
        >
          <p>
            The stored settings and the {name === 'Webhook' ? 'signing secret' : 'token'} are deleted. Tickets that exist stay, and so do the links to them.
          </p>
        </Confirm>
      )}
    </>
  );
}
