import { withEnv } from '../access';
import { download, KINDS, SEVERITIES, useApi, type Overview } from '../api';
import { SeverityBar, Trend } from '../charts';
import { Link, useLocation } from '../router';
import { useFlag, useSession } from '../session';
import { cap, Empty, Env, EnvPicker, ErrorBox, kindLabel, Load, n, PageHead, Icon, plural, SevCounts, SevGlyph, Time, useSubmit } from '../ui';

export function OverviewPage() {
  const { user } = useSession();
  const env = useLocation().search.get('environment') ?? '';
  const data = useApi<Overview>(withEnv('/overview', env));
  const canExport = useFlag('export');
  return (
    <>
      <PageHead title="Overview">
        {canExport && Boolean(data.data?.projects) && <Report key={env} env={env} />}
        <EnvPicker />
      </PageHead>
      <Load of={data} rows={10}>
        {(o) =>
          o.projects === 0 && env ? (
            <Empty title="No projects in this environment">
              <p>Either none is assigned to it, or you have no access to the ones that are.</p>
              <Link className="btn" to="/">
                Show all environments
              </Link>
            </Empty>
          ) : o.projects === 0 && user.role === 'none' && !user.canCreateProjects ? (
            <NoAccess />
          ) : o.projects === 0 ? (
            <Empty title="No projects yet">
              <p>Add a repository to scan from the server, or push a report from your own machine or CI.</p>
              {user.canCreateProjects && (
                <Link className="btn primary" to="/projects?new=1">
                  Add a project
                </Link>
              )}
            </Empty>
          ) : (
            <Body o={o} env={env} />
          )
        }
      </Load>
    </>
  );
}

/** Saves a summary to send to people who do not use the dashboard. */
function Report({ env }: { env: string }) {
  const { busy, error, onSubmit } = useSubmit(async (f) => download(withEnv(`/report?days=${f.get('days')}`, env)));
  return (
    <div className="report" role="group" aria-label="Download report">
      <span>Download report</span>
      {[7, 30, 90].map((days) => (
        <form key={days} onSubmit={onSubmit}>
          <input type="hidden" name="days" value={days} />
          <button className="link-btn" disabled={busy}>
            {`${days} days`}
          </button>
        </form>
      ))}
      {error && <ErrorBox error={error} />}
    </div>
  );
}

export function NoAccess() {
  const { user } = useSession();
  return (
    <Empty title="You do not have access to a project yet">
      <p>
        You are signed in as <b className="break">{user.email}</b>. Ask an administrator{user.org && ` of ${user.org}`} to give you a role, or to add you to a group that has access. Then reload this page.
      </p>
    </Empty>
  );
}

function Body({ o, env }: { o: Overview; env: string }) {
  const issues = (query: string) => withEnv(`/issues?${query}`, env);
  const total = SEVERITIES.reduce((sum, s) => sum + (o.open[s] ?? 0), 0);
  const kinds = KINDS.map((k) => ({ k, v: o.byKind[k] ?? 0 })).sort((a, b) => b.v - a.v);
  const maxKind = Math.max(1, ...kinds.map((x) => x.v));
  const top = o.topProjects ?? [];
  const trends = useFlag('trends');
  return (
    <div className="overview">
      {o.staleProjects > 0 && (
        <div className="notice bad">
          <Icon name="issues" />
          <p>
            <Link to={withEnv('/projects?stale=1', env)}>{o.staleProjects === 1 ? '1 project has' : `${n(o.staleProjects)} projects have`} not been scanned lately</Link>. New problems there stay unseen.
          </p>
        </div>
      )}
      <section className="hero" aria-label="Open issues">
        <div className="hero-n">
          <strong>{n(total)}</strong>
          <span>open {total === 1 ? 'issue' : 'issues'} in {plural(o.projects, 'project')}</span>
        </div>
        <div className="hero-sev">
          <SeverityBar counts={o.open} />
          <ul>
            {SEVERITIES.filter((s) => s !== 'unknown' || o.open.unknown).map((s) => (
              <li key={s}>
                <Link to={issues(`severity=${s}`)}>
                  <SevGlyph s={s} />
                  <strong>{n(o.open[s])}</strong> {cap(s)}
                </Link>
              </li>
            ))}
          </ul>
        </div>
        <dl className="facts">
          <div className={o.kev ? 'alarm' : ''}>
            <dt>
              <Link to={issues('kev=1')}>Known exploited</Link>
            </dt>
            <dd>{n(o.kev)}</dd>
          </div>
          <div>
            <dt>
              <Link to={issues('fixable=1')}>Fix available</Link>
            </dt>
            <dd>{n(o.fixable)}</dd>
          </div>
          <div>
            <dt>
              <Link to={issues('status=fixed')}>Fixed in 30 days</Link>
            </dt>
            <dd>{n(o.fixedLast30d)}</dd>
          </div>
          {trends && (
            <div>
              <dt>Average time to fix</dt>
              <dd>{o.mttrDays === null ? 'No data' : plural(Math.round(o.mttrDays * 10) / 10, 'day')}</dd>
            </div>
          )}
        </dl>
      </section>

      <div className={trends ? 'cols' : undefined}>
        {!trends ? null : o.trend?.length ? (
          <Trend points={o.trend} />
        ) : (
          <section className="panel">
            <h2>Open issues, last 30 days</h2>
            <p className="muted">The trend starts after the first scan.</p>
          </section>
        )}
        <section className="panel">
          <header>
            <h2>Open issues by type</h2>
          </header>
          <ul className="bars">
            {kinds.map(({ k, v }) => (
              <li key={k}>
                <Link to={issues(`kind=${k}`)}>
                  <span>{kindLabel(k)}</span>
                  <span className="track">
                    {v > 0 && <i style={{ width: `${(v / maxKind) * 100}%` }} />}
                  </span>
                  <b>{n(v)}</b>
                </Link>
              </li>
            ))}
          </ul>
        </section>
      </div>

      <section className="panel flush">
        <header>
          <h2>Projects at highest risk</h2>
          <Link to={withEnv('/projects', env)}>All projects</Link>
        </header>
        {top.length === 0 ? (
          <p className="muted pad">No project has open issues.</p>
        ) : (
          <table className="list projects">
            <thead>
              <tr>
                <th scope="col">Project</th>
                <th scope="col">Environment</th>
                <th scope="col" className="num">Top score</th>
                <th scope="col">Open issues</th>
                <th scope="col">Last complete scan</th>
              </tr>
            </thead>
            <tbody>
              {top.map((p) => (
                <tr key={p.id}>
                  <td className="main">
                    <Link to={`/projects/${encodeURIComponent(p.id)}`}>{p.name}</Link>
                  </td>
                  <td>
                    <Env name={p.environment} />
                  </td>
                  <td className="num" data-l="Top score">{n(p.score)}</td>
                  <td>
                    <SevCounts counts={p.open} />
                  </td>
                  <td data-l="Scanned">
                    <Time at={p.lastScanAt} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </div>
  );
}
