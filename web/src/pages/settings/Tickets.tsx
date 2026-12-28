import { useState, type FormEvent, type ReactNode } from 'react';
import { api, useApi, type JiraConfig, type TrackerConfig } from '../../api';
import { Link } from '../../router';
import { useFlag } from '../../session';
import { Confirm, Copy, ErrorBox, Field, Icon, Load, useSubmit } from '../../ui';

export function Tickets() {
  const jira = useApi<JiraConfig>('/jira');
  const gitlab = useApi<TrackerConfig>('/trackers/gitlab');
  const [removed, setRemoved] = useState({ jira: 0, gitlab: 0 }); // a new key empties the form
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
        {(c) => <GitLabForm key={removed.gitlab} c={c} onSaved={gitlab.setData} onRemoved={(next) => { gitlab.setData(next); setRemoved((r) => ({ ...r, gitlab: r.gitlab + 1 })); }} />}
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

function GitLabForm({ c, onSaved, onRemoved }: { c: TrackerConfig; onSaved: (c: TrackerConfig) => void; onRemoved: (c: TrackerConfig) => void }) {
  const [v, setV] = useState({ site: c.site || 'https://gitlab.com', project: c.project, token: '' });
  const [saved, setSaved] = useState(false);
  const set = (k: keyof typeof v, value: string) => {
    setSaved(false);
    setV((x) => ({ ...x, [k]: value }));
  };
  const moved = v.site.trim().replace(/\/$/, '') !== c.site;
  const needToken = !c.tokenSet || moved;
  const { busy, error, onSubmit } = useSubmit(async () => {
    setSaved(false);
    const { token, ...rest } = v;
    const next = await api<TrackerConfig>('/trackers/gitlab', { method: 'PUT', body: { ...rest, ...(token && { token }) } });
    onSaved(next);
    setV({ site: next.site, project: next.project, token: '' });
    setSaved(true);
  });
  return (
    <SettingsForm name="GitLab" title="GitLab" path="/trackers/gitlab" {...{ c, busy, error, saved, onSubmit, onRemoved }}>
      <Field label="GitLab address" hint="gitlab.com or your own GitLab.">
        {(id, h) => <input id={id} type="url" required pattern="https://.+" title="An address that starts with https://" value={v.site} onChange={(e) => set('site', e.target.value)} aria-describedby={h} autoComplete="off" />}
      </Field>
      <div className="pair">
        <Field label="GitLab project" hint="All tickets go there, as confidential issues. Public projects are refused.">
          {(id, h) => <input id={id} required maxLength={500} placeholder="group/project" value={v.project} onChange={(e) => set('project', e.target.value)} aria-describedby={h} autoComplete="off" />}
        </Field>
        <Field label="Access token" hint={!c.tokenSet ? 'A token of that project with the api scope. Stored encrypted and never shown again.' : moved ? 'A new address needs the token again.' : 'A token is stored and is never shown. Leave empty to keep it.'}>
          {(id, h) => <input id={id} type="password" required={needToken} maxLength={2000} value={v.token} placeholder={needToken ? '' : 'Stored'} onChange={(e) => set('token', e.target.value)} aria-describedby={h} autoComplete="new-password" />}
        </Field>
      </div>
    </SettingsForm>
  );
}

function NoKey({ name }: { name: string }) {
  return (
    <div className="notice bad">
      <Icon name="issues" />
      <div>
        <p>
          <b>{name} cannot be used yet.</b> The server has no <code>WARDORI_SECRET_KEY</code>, which encrypts the {name} token. Create a key, set it on the server, keep a copy in a safe place, and restart:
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
              Saved. The first ticket shows whether {name} accepts these settings.
            </>
          )}
        </div>
        <div className="row">
          <button className="btn primary" disabled={busy || !c.available}>
            {busy ? 'Saving…' : 'Save'}
          </button>
          {c.configured && (
            <button type="button" className="btn" onClick={() => setRemoving(true)}>
              Remove {name}
            </button>
          )}
        </div>
      </form>
      {removing && (
        <Confirm
          title={`Remove ${name}?`}
          action="Remove"
          onClose={() => setRemoving(false)}
          onConfirm={async () => {
            await api(path, { method: 'DELETE' });
            onRemoved(await api<T>(path));
          }}
        >
          <p>The stored settings and the token are deleted. Tickets in {name} stay, and so do the links to them.</p>
        </Confirm>
      )}
    </>
  );
}
