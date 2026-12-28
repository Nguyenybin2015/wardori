import { useState } from 'react';
import { api, useApi, type JiraConfig } from '../../api';
import { Link } from '../../router';
import { useFlag } from '../../session';
import { Confirm, Copy, ErrorBox, Field, Icon, Load, useSubmit } from '../../ui';

export function Tickets() {
  const jira = useApi<JiraConfig>('/jira');
  const [removed, setRemoved] = useState(0); // a new key empties the form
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
        {(c) => <JiraForm key={removed} c={c} onSaved={jira.setData} onRemoved={(next) => { jira.setData(next); setRemoved((n) => n + 1); }} />}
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
  const [removing, setRemoving] = useState(false);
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
    <>
      <form className="card" onSubmit={onSubmit}>
        <h3>Jira Cloud</h3>
        {!c.available && (
          <div className="notice bad">
            <Icon name="issues" />
            <div>
              <p>
                <b>Jira cannot be used yet.</b> The server has no <code>WARDORI_SECRET_KEY</code>, which encrypts the Jira token. Create a key, set it on the server, keep a copy in a safe place, and restart:
              </p>
              <div className="cmd">
                <code>openssl rand -base64 32</code>
                <Copy text="openssl rand -base64 32" />
              </div>
            </div>
          </div>
        )}
        <fieldset disabled={!c.available}>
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
        </fieldset>
        {error && <ErrorBox error={error} />}
        <div role="status" className={saved ? 'state ok' : undefined}>
          {saved && (
            <>
              <Icon name="ok" />
              Saved. The first ticket shows whether Jira accepts these settings.
            </>
          )}
        </div>
        <div className="row">
          <button className="btn primary" disabled={busy || !c.available}>
            {busy ? 'Saving…' : 'Save'}
          </button>
          {c.configured && (
            <button type="button" className="btn" onClick={() => setRemoving(true)}>
              Remove Jira
            </button>
          )}
        </div>
      </form>
      {removing && (
        <Confirm
          title="Remove Jira?"
          action="Remove"
          onClose={() => setRemoving(false)}
          onConfirm={async () => {
            await api('/jira', { method: 'DELETE' });
            onRemoved(await api<JiraConfig>('/jira'));
          }}
        >
          <p>The stored settings and the token are deleted. Tickets in Jira stay, and so do the links to them.</p>
        </Confirm>
      )}
    </>
  );
}
