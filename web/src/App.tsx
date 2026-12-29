import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { withEnv } from './access';
import { api, ApiError, setAuthHandlers, type User } from './api';
import { IssuePage } from './pages/Issue';
import { IssuesPage } from './pages/Issues';
import { Login } from './pages/Login';
import { OverviewPage } from './pages/Overview';
import { ProjectPage } from './pages/Project';
import { ProjectsPage } from './pages/Projects';
import { SettingsPage } from './pages/settings/Settings';
import { UpgradesPage } from './pages/Upgrades';
import { Link, navigate, useLocation } from './router';
import { ROLE_LABEL, SessionCtx } from './session';
import { Empty, ErrorBox, Icon, Loading, Logo, PageHead } from './ui';

const NAV = [
  { to: '/', label: 'Overview', icon: 'overview' },
  { to: '/issues', label: 'Issues', icon: 'issues' },
  { to: '/upgrades', label: 'Upgrades', icon: 'upgrades' },
  { to: '/projects', label: 'Projects', icon: 'projects' },
  { to: '/settings', label: 'Settings', icon: 'settings' },
] as const;

type Theme = 'system' | 'light' | 'dark';
function ThemePicker() {
  const [theme, setTheme] = useState<Theme>(() => (document.documentElement.dataset.theme as Theme | undefined) ?? 'system');
  const pick = (t: Theme) => {
    setTheme(t);
    if (t === 'system') delete document.documentElement.dataset.theme;
    else document.documentElement.dataset.theme = t;
    try {
      localStorage.setItem('wardori-theme', t);
    } catch {
      /* storage blocked: the choice lasts until reload */
    }
  };
  return (
    <select aria-label="Theme" value={theme} onChange={(e) => pick(e.target.value as Theme)}>
      <option value="system">System theme</option>
      <option value="light">Light</option>
      <option value="dark">Dark</option>
    </select>
  );
}

function Page() {
  const { path } = useLocation();
  const [, section, id, tab] = path.split('/').map((p) => {
    try {
      return decodeURIComponent(p);
    } catch {
      return p;
    }
  });
  if (path === '/') return <OverviewPage />;
  if (section === 'issues' || section === 'findings') return id ? <IssuePage key={id} id={id} /> : <IssuesPage />;
  if (section === 'upgrades' && !id) return <UpgradesPage />;
  if (section === 'projects') return id ? <ProjectPage key={id} id={id} tab={tab ?? 'issues'} /> : <ProjectsPage />;
  if (section === 'settings') return <SettingsPage tab={id ?? 'account'} />;
  return (
    <>
      <PageHead title="Page not found" />
      <Empty title="There is nothing at this address">
        <Link to="/">Go to the overview</Link>
      </Empty>
    </>
  );
}

export function App() {
  const { path, search } = useLocation();
  const env = useRef('');
  if (path === '/' || path === '/issues' || path === '/upgrades' || path === '/projects') env.current = search.get('environment') ?? '';
  const [user, setUser] = useState<User | null>();
  const [error, setError] = useState<Error>();
  const load = useCallback(() => {
    setError(undefined);
    api<User>('/me').then(setUser, (e: Error) => (e instanceof ApiError && e.status === 401 ? setUser(null) : setError(e)));
  }, []);
  useEffect(() => {
    // A 403 or a feature that was turned off means that the page showed something the caller may no longer do: read the role and flags again.
    setAuthHandlers(
      () => setUser(null),
      () => void api<User>('/me').then(setUser, () => {}),
    );
    load();
  }, [load]);
  useEffect(() => {
    if (user && path === '/login') navigate('/', { replace: true });
  }, [user, path]);
  const session = useMemo(() => {
    if (!user) return null;
    const logout = async () => {
      try {
        await api('/logout', { method: 'POST' });
        setUser(null);
      } catch (e) {
        if (!(e instanceof ApiError && e.status === 401)) alert(`You are still signed in. ${(e as Error).message}`);
      }
    };
    return { user, logout: () => void logout(), reload: load };
  }, [user, load]);

  if (error)
    return (
      <main className="boot">
        <Logo />
        <ErrorBox error={error} retry={load} />
      </main>
    );
  if (user === undefined)
    return (
      <main className="boot">
        <Logo />
        <Loading rows={2} />
      </main>
    );
  if (!session) return <Login onLogin={setUser} />;

  const active = path === '/' ? '/' : `/${path.split('/')[1]}`;
  return (
    <SessionCtx.Provider value={session}>
      <a
        className="skip"
        href="#main"
        onClick={(e) => {
          e.preventDefault();
          document.getElementById('main')?.focus();
        }}
      >
        Skip to content
      </a>
      <div className="shell">
        <aside className="side">
          <Link to={withEnv('/', env.current)} aria-label="Wardori, overview" className="home">
            <Logo />
          </Link>
          <nav aria-label="Main">
            {NAV.filter((i) => i.to !== '/upgrades' || session.user.features?.upgrades).map((i) => (
              <Link key={i.to} to={i.to === '/settings' ? i.to : withEnv(i.to, env.current)} aria-current={active === i.to ? 'page' : undefined}>
                <Icon name={i.icon} />
                {i.label}
              </Link>
            ))}
          </nav>
          <div className="who">
            <ThemePicker />
            <div className="me">
              <span title={session.user.email}>{session.user.email}</span>
              <small>
                {ROLE_LABEL[session.user.role]}
                {session.user.org && `, ${session.user.org}`}
              </small>
            </div>
            <button className="btn small" onClick={session.logout}>
              Sign out
            </button>
          </div>
        </aside>
        <main id="main" tabIndex={-1}>
          <Page />
        </main>
      </div>
    </SessionCtx.Provider>
  );
}
