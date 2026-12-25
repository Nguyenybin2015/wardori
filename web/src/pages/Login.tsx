import { useEffect, useState } from 'react';
import { api, useApi, type AuthConfig, type User } from '../api';
import { useLocation } from '../router';
import { ErrorBox, Field, Icon, Logo, Mark, useSubmit } from '../ui';

const SSO_ERRORS: Record<string, string> = {
  unavailable: 'Single sign-on is not set up for this organisation, or your identity provider cannot be reached. Check the organisation name, or try again in a few minutes.',
  denied: 'Your identity provider did not let you in, or you cancelled. If you should have access, ask whoever manages it.',
  expired: 'The sign-in took too long or was already used. Start again.',
  not_allowed: 'Your identity provider knows you, but this organisation does not accept your account. Your email may be missing, not verified, or in a domain that is not allowed. Ask a Wardori administrator.',
  failed: 'Single sign-on failed. Try again. If it keeps failing, an administrator can find the cause in the server log.',
};

export function Login({ onLogin }: { onLogin: (u: User) => void }) {
  const { path, search } = useLocation();
  const config = useApi<AuthConfig>('/auth-config');
  const [askOrg, setAskOrg] = useState(false);
  useEffect(() => {
    document.title = 'Sign in · Wardori';
  }, []);
  const { busy, error, onSubmit } = useSubmit(async (f) => {
    onLogin(await api<User>('/login', { method: 'POST', body: { email: String(f.get('email')).trim(), password: String(f.get('password')) } }));
  });
  const code = search.get('sso_error');
  const sso = config.data?.sso?.enabled ? config.data.sso : null;
  const back = path === '/login' ? '/' : path + (search.size ? `?${search}` : '');
  // A full page load: the server answers with a redirect to the identity provider.
  const start = (org: string) => `/api/sso/start?${new URLSearchParams({ org, return: back })}`;
  const label = sso?.label ? `Sign in with ${sso.label}` : 'Sign in with single sign-on';

  return (
    <main className="login">
      <div className="login-stone">
        <Mark />
      </div>
      <div className="login-form">
        <Logo />
        <h1>Sign in</h1>
        {code !== null && <ErrorBox error={new Error(SSO_ERRORS[code] ?? SSO_ERRORS.failed)} />}
        {sso && (
          <>
            {sso.org ? (
              <a className="btn primary" href={start(sso.org)}>
                <Icon name="key" />
                {label}
              </a>
            ) : askOrg ? (
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  location.assign(start(String(new FormData(e.currentTarget).get('org')).trim()));
                }}
              >
                <Field label="Organisation name" hint="As your administrator named it in Wardori.">
                  {(id, h) => <input id={id} name="org" required pattern=".*\S.*" autoFocus autoComplete="organization" aria-describedby={h} />}
                </Field>
                <button className="btn primary">Continue</button>
              </form>
            ) : (
              <button className="btn primary" onClick={() => setAskOrg(true)}>
                <Icon name="key" />
                {label}
              </button>
            )}
            <p className="or">or use a password</p>
          </>
        )}
        {config.error && (
          <p className="muted">
            Could not check for single sign-on.{' '}
            <button className="link-btn" onClick={config.reload}>
              Try again
            </button>
          </p>
        )}
        <form onSubmit={onSubmit}>
          <Field label="Email">{(id) => <input id={id} name="email" type="email" autoComplete="username" required />}</Field>
          <Field label="Password">{(id) => <input id={id} name="password" type="password" autoComplete="current-password" required />}</Field>
          {error && <ErrorBox error={error} />}
          <button className={`btn ${sso ? '' : 'primary'}`} disabled={busy}>
            {busy ? 'Signing in…' : sso ? 'Sign in with password' : 'Sign in'}
          </button>
        </form>
        <p className="muted">
          No account? Ask an administrator, or create the first one on the server with <code>wardori user create</code>.
        </p>
      </div>
    </main>
  );
}
