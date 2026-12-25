import { useState, type ReactNode } from 'react';
import { api, ROLES, useApi, type Role, type SsoConfig } from '../../api';
import { Link } from '../../router';
import { ROLE_HELP, ROLE_LABEL } from '../../session';
import { Confirm, Copy, ErrorBox, Field, Icon, Load, useSubmit } from '../../ui';

const PROVIDERS: Record<string, { issuer: string; steps: ReactNode[] }> = {
  Google: {
    issuer: 'https://accounts.google.com',
    steps: [
      'In Google Cloud, open Google Auth Platform, then Clients, and create a client of type “Web application”.',
      'Add the redirect URL above under “Authorised redirect URIs”.',
      'Set the allowed domains below. Google signs in anyone with a Google account, so Wardori requires them.',
      'Google does not send groups. Add people to groups by hand.',
    ],
  },
  'Entra ID': {
    issuer: 'https://login.microsoftonline.com/TENANT-ID/v2.0',
    steps: [
      'In Entra, open App registrations and register an app. Choose the platform “Web” and paste the redirect URL above.',
      'Use the tenant ID of your directory in the issuer. The shared addresses “common” and “organizations” are refused.',
      'Create a client secret and paste its value, not its ID. Note when it expires.',
      'Under Token configuration, add the optional claim “email” and a groups claim. Entra sends group object IDs, so use those as the single sign-on group in Groups.',
    ],
  },
  Okta: {
    issuer: 'https://YOUR-ORG.okta.com',
    steps: [
      'Create an app integration of type “OIDC”, then “Web Application”.',
      'Paste the redirect URL above under “Sign-in redirect URIs”, and assign the app to the people who need it.',
      'On the Sign On tab, add a groups claim named “groups” with a filter that matches the groups you want to send.',
    ],
  },
  Keycloak: {
    issuer: 'https://HOST/realms/REALM',
    steps: [
      'Create an OpenID Connect client with “Client authentication” on, and paste the redirect URL above under “Valid redirect URIs”.',
      'The secret is on the Credentials tab.',
      'Add a “Group Membership” mapper with the claim name “groups”. Turn off “Full group path”, or write the group names with their leading slash.',
      'Mark each user\'s email as verified. Wardori refuses emails that are not.',
    ],
  },
};

export function Sso() {
  const sso = useApi<SsoConfig>('/sso');
  const [removed, setRemoved] = useState(0); // a new key empties the form
  return (
    <Load of={sso} rows={6}>
      {(c) => <Form key={removed} c={c} onSaved={sso.setData} onRemoved={(next) => { sso.setData(next); setRemoved((n) => n + 1); }} />}
    </Load>
  );
}

const domains = (s: string) => [...new Set(s.split(/[\s,;]+/).map((d) => d.replace(/^@/, '').toLowerCase()).filter(Boolean))];

function Form({ c, onSaved, onRemoved }: { c: SsoConfig; onSaved: (c: SsoConfig) => void; onRemoved: (c: SsoConfig) => void }) {
  const [provider, setProvider] = useState('Google');
  const [v, setV] = useState({
    enabled: c.configured ? c.enabled : true,
    issuer: c.issuer ?? '',
    clientId: c.clientId ?? '',
    secret: '',
    label: c.label ?? '',
    domains: (c.allowedDomains ?? []).join(', '),
    groupsClaim: c.groupsClaim || 'groups',
    defaultRole: (c.defaultRole || 'none') as Role,
    requireSso: c.requireSso ?? false,
  });
  const [saved, setSaved] = useState(false);
  const [removing, setRemoving] = useState(false);
  const set = <K extends keyof typeof v>(k: K, value: (typeof v)[K]) => {
    setSaved(false);
    setV((x) => ({ ...x, [k]: value }));
  };
  const allowed = domains(v.domains);
  const issuerChanged = v.issuer.trim() !== (c.issuer ?? '');
  const needSecret = !c.secretSet || issuerChanged;
  const { busy, error, onSubmit } = useSubmit(async () => {
    setSaved(false);
    const { secret, domains: _, ...rest } = v;
    const body = { ...rest, issuer: v.issuer.trim(), clientId: v.clientId.trim(), label: v.label.trim(), groupsClaim: v.groupsClaim.trim(), allowedDomains: allowed, ...(secret && { clientSecret: secret }) };
    onSaved(await api<SsoConfig>('/sso', { method: 'PUT', body }));
    setV((x) => ({ ...x, secret: '' }));
    setSaved(true);
  });
  const hint = PROVIDERS[provider];
  const google = /^https:\/\/accounts\.google\.com\/?$/.test(v.issuer.trim());
  const endsSessions = c.configured && ((c.enabled && !v.enabled) || issuerChanged);
  return (
    <>
      <p className="intro">People sign in with your identity provider over OpenID Connect. Each organisation has one provider.</p>
      {!c.available && (
        <div className="notice bad">
          <Icon name="issues" />
          <div>
            <p>
              <b>Single sign-on cannot be set up yet.</b> The server has no <code>WARDORI_SECRET_KEY</code>, which encrypts the client secret. Create a key, set it on the server, keep a copy in a safe place, and restart:
            </p>
            <div className="cmd">
              <code>openssl rand -base64 32</code>
              <Copy text="openssl rand -base64 32" />
            </div>
          </div>
        </div>
      )}
      {c.configured && c.available && (
        <p className={`state ${c.enabled ? 'ok' : 'wait'} intro`}>
          <Icon name={c.enabled ? 'ok' : 'skip'} />
          {c.enabled ? `On${c.requireSso ? ', and required for everyone but administrators' : ''}` : 'Set up, but turned off'}
        </p>
      )}

      <section className="card">
        <h3>1. Register Wardori with your provider</h3>
        <div className="field">
          <span className="label">Redirect URL</span>
          <div className="cmd">
            <code>{c.redirectUrl}</code>
            <Copy text={c.redirectUrl} />
          </div>
        </div>
        <div className="seg" role="group" aria-label="Setup steps for">
          {Object.keys(PROVIDERS).map((p) => (
            <button key={p} type="button" aria-pressed={provider === p} onClick={() => setProvider(p)}>
              {p}
            </button>
          ))}
        </div>
        {hint && (
          <>
            <ol className="steps">
              {hint.steps.map((s, k) => (
                <li key={k}>{s}</li>
              ))}
            </ol>
            <p>
              Issuer: <code className="break">{hint.issuer}</code>
            </p>
          </>
        )}
      </section>

      <form className="card" onSubmit={onSubmit}>
        <h3>2. Connect it</h3>
        <fieldset disabled={!c.available}>
          <Field label="Issuer" hint="An https address. The server reads the provider's settings from it when you save.">
            {(id, h) => <input id={id} type="url" required pattern="https://.+" title="An address that starts with https://" placeholder={hint?.issuer} value={v.issuer} onChange={(e) => set('issuer', e.target.value)} aria-describedby={h} autoComplete="off" />}
          </Field>
          <div className="pair">
            <Field label="Client ID">{(id) => <input id={id} required value={v.clientId} onChange={(e) => set('clientId', e.target.value)} autoComplete="off" />}</Field>
            <Field label="Client secret" hint={c.secretSet ? (issuerChanged ? 'A new issuer needs a new secret.' : 'A secret is stored and is never shown. Leave empty to keep it.') : 'Stored encrypted. It is never shown again.'}>
              {(id, h) => <input id={id} type="password" required={needSecret} value={v.secret} placeholder={needSecret ? '' : 'Stored'} onChange={(e) => set('secret', e.target.value)} aria-describedby={h} autoComplete="new-password" />}
            </Field>
          </div>
          <Field label="Name on the sign-in button (optional)" hint={`Button: “${v.label.trim() ? `Sign in with ${v.label.trim()}` : 'Sign in with single sign-on'}”`}>
            {(id, h) => <input id={id} maxLength={60} placeholder="Acme" value={v.label} onChange={(e) => set('label', e.target.value)} aria-describedby={h} autoComplete="off" />}
          </Field>
        </fieldset>

        <h3>3. Decide who gets in</h3>
        <fieldset disabled={!c.available}>
          <Field label={`Allowed email domains${google ? ' (required for Google)' : ''}`} hint="Separate with commas. Empty = every email your provider confirms.">
            {(id, h) => <input id={id} required={google} placeholder="example.com" value={v.domains} onChange={(e) => set('domains', e.target.value)} aria-describedby={h} autoComplete="off" />}
          </Field>
          {!allowed.length && google && <Warn>Add your domain. Without one, anyone with a Google account could sign in.</Warn>}
          <Field label="Groups claim" hint="The claim that lists a person's groups. Usually “groups”.">
            {(id, h) => <input id={id} value={v.groupsClaim} required onChange={(e) => set('groupsClaim', e.target.value)} aria-describedby={h} autoComplete="off" />}
          </Field>
          <p className="muted">
            At each sign-in, people join the groups whose “single sign-on group” matches. Set that under <Link to="/settings/groups">Groups</Link>.
          </p>
          <Field label="Role of new users" hint={ROLE_HELP[v.defaultRole]}>
            {(id, h) => (
              <select id={id} value={v.defaultRole} onChange={(e) => set('defaultRole', e.target.value as Role)} aria-describedby={h}>
                {ROLES.filter((r) => r !== 'admin' || v.defaultRole === 'admin').map((r) => (
                  <option key={r} value={r}>
                    {ROLE_LABEL[r]}
                  </option>
                ))}
              </select>
            )}
          </Field>
          {v.defaultRole !== 'none' && (
            <Warn>
              Everyone who signs in for the first time gets the role “{ROLE_LABEL[v.defaultRole]}” on every project, production included. “{ROLE_LABEL.none}” is safer: groups and grants then decide.
            </Warn>
          )}
          <label className="radio">
            <input type="checkbox" checked={v.enabled} onChange={(e) => set('enabled', e.target.checked)} />
            <span>
              Turn on single sign-on
              <small>Shows the button on the sign-in page.</small>
            </span>
          </label>
          <label className="radio">
            <input type="checkbox" checked={v.requireSso} onChange={(e) => set('requireSso', e.target.checked)} />
            <span>
              Require single sign-on
              <small>Passwords stop working, except for administrators, who keep them for emergencies.</small>
            </span>
          </label>
          {v.requireSso && !v.enabled && <Warn>Single sign-on is off, so only administrators could sign in.</Warn>}
        </fieldset>
        {endsSessions && <Warn>Saving signs out everyone who used single sign-on, and removes the group memberships that came from it.</Warn>}
        {error && <ErrorBox error={error} />}
        <div role="status" className={saved ? 'state ok' : undefined}>
          {saved && (
            <>
              <Icon name="ok" />
              Saved. Try it in a private window before you sign out.
            </>
          )}
        </div>
        <div className="row">
          <button className="btn primary" disabled={busy || !c.available}>
            {busy ? 'Checking the provider…' : 'Save'}
          </button>
          {c.configured && (
            <button type="button" className="btn" onClick={() => setRemoving(true)}>
              Remove single sign-on
            </button>
          )}
        </div>
      </form>
      {removing && (
        <Confirm
          title="Remove single sign-on?"
          action="Remove"
          onClose={() => setRemoving(false)}
          onConfirm={async () => {
            await api('/sso', { method: 'DELETE' });
            onRemoved(await api<SsoConfig>('/sso'));
          }}
        >
          <p>The stored settings and the client secret are deleted. Everyone who used single sign-on is signed out and loses the group memberships that came from it. People without a password can no longer sign in.</p>
        </Confirm>
      )}
    </>
  );
}

const Warn = ({ children }: { children: ReactNode }) => (
  <p className="warn">
    <Icon name="issues" />
    <span>{children}</span>
  </p>
);
