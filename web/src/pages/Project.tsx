import { useEffect, useState } from 'react';
import { inScope } from '../access';
import { api, guard, useApi, type Package, type Page, type Project, type Scan, type ScannerRun, type Token } from '../api';
import { Link, navigate } from '../router';
import { runBadge, summarizeScan } from '../scanState';
import { atLeast, useSession, useFlag } from '../session';
import { cap, Confirm, Copy, Dialog, duration, Empty, Env, ErrorBox, ExtLink, Field, Icon, kindLabel, Load, PageHead, Pager, plural, SevCounts, shellQuote, Time, useSubmit } from '../ui';
import { Reveal, TokenDialog, TokenTable, type NewToken } from './settings/Tokens';
import { IssueList } from './Issues';
import { EnvSelect, Stale } from './Projects';

const TABS = { issues: 'Issues', scans: 'Scans', packages: 'Packages and licences', keys: 'Scan keys' } as const;

export function ProjectPage({ id, tab }: { id: string; tab: string }) {
  const base = `/projects/${encodeURIComponent(id)}`;
  const project = useApi<Project>(base);
  const scans = useApi<Scan[] | null>(`${base}/scans`);
  const [removing, setRemoving] = useState(false);
  const [editing, setEditing] = useState(false);
  const [keying, setKeying] = useState(false);
  const [confirming, setConfirming] = useState(false);
  const [key, setKey] = useState<NewToken>();
  const { role } = useSession().user;
  const admin = atLeast(role, 'admin');
  const tickets = useFlag('tickets') && atLeast(role, 'member');
  const canScan = useFlag('manualScan');
  const packages = useFlag('packages');
  const upgrades = useFlag('upgrades');
  const latest = scans.data?.[0];
  const busy = latest?.status === 'queued' || latest?.status === 'running';
  const { reload } = scans;
  const reloadProject = project.reload;
  useEffect(() => {
    if (!busy) return;
    const t = setInterval(reload, 4000);
    return () => {
      clearInterval(t);
      reloadProject();
    };
  }, [busy, reload, reloadProject]);
  const scan = useSubmit(async () => {
    await guard(reloadProject, async () => {
      await api(`${base}/scan`, { method: 'POST' });
      reload();
      navigate(`${base}/scans`);
    });
  });
  const latestSummary = summarizeScan(latest);

  return (
    <Load of={project} rows={10} title="Project">
      {(p) => (
        <>
          <PageHead
            title={p.name}
            back={
              <Link className="back" to="/projects">
                <Icon name="back" />
                Projects
              </Link>
            }
            sub={
              <>
                <Env name={p.environment} />
                {p.repoUrl ? <ExtLink url={p.repoUrl} /> : <span>{p.targetType === 'image' ? 'Container image' : 'Reports come from the CLI'}</span>}
                {p.branch && <span className="mono">{p.branch}</span>}
                <SevCounts counts={p.open} />
                <Stale p={p} />
              </>
            }
          >
            {admin && (
              <button className="btn" onClick={() => setKeying(true)}>
                Create scan key
              </button>
            )}
            {tickets && p.githubIssues && (
              <button className="btn" onClick={() => setConfirming(true)}>
                {p.githubIssues === 'confirmed' ? 'Stop GitHub issues' : 'Allow GitHub issues'}
              </button>
            )}
            {atLeast(p.role, 'member') && (
              <>
                <button className="btn" onClick={() => setRemoving(true)}>
                  Delete
                </button>
                <button className="btn" onClick={() => setEditing(true)}>
                  Edit
                </button>
              </>
            )}
            {canScan && atLeast(p.role, 'developer') && p.repoUrl && (
              <button className="btn primary" disabled={busy || scan.busy} onClick={() => void scan.run(new FormData())}>
                {busy ? 'Scan in progress' : 'Scan now'}
              </button>
            )}
          </PageHead>
          {scan.error && <ErrorBox error={scan.error} />}
          {latestSummary.banner && tab !== 'scans' && (
            <div className="notice bad">
              <Icon name="issues" />
              <p>
                <b>{latestSummary.banner.headline}</b> {latestSummary.banner.detail} <Link to={`${base}/scans`}>{latestSummary.banner.linkLabel}</Link>
              </p>
            </div>
          )}
          <nav className="tabs" aria-label="Project">
            {Object.entries(TABS)
              .filter(([k]) => (admin || k !== 'keys') && (packages || k !== 'packages'))
              .map(([k, l]) => (
              <Link key={k} to={k === 'issues' ? base : `${base}/${k}`} aria-current={tab === k ? 'page' : undefined}>
                {l}
              </Link>
            ))}
            {upgrades && <Link to={`/upgrades?project=${encodeURIComponent(id)}`}>Upgrades</Link>}
          </nav>
          {tab === 'scans' ? <Scans scans={scans} project={p} /> : tab === 'packages' && packages ? <Packages base={base} /> : tab === 'keys' && admin ? <Keys p={p} created={key} onSeen={() => setKey(undefined)} /> : <IssueList projectId={id} />}
          {keying && (
            <TokenDialog
              project={p}
              onClose={() => setKeying(false)}
              onDone={(t) => {
                setKeying(false);
                setKey(t);
                navigate(`${base}/keys`);
              }}
            />
          )}
          {confirming && <GitHubIssues p={p} base={base} onClose={() => setConfirming(false)} reload={reloadProject} />}
          {editing && <EditProject p={p} base={base} onClose={() => setEditing(false)} reload={reloadProject} />}
          {removing && (
            <Confirm
              title={`Delete ${p.name}${p.environment && ` in ${p.environment}`}?`}
              action="Delete project"
              onClose={() => setRemoving(false)}
              onConfirm={async () => {
                await guard(reloadProject, async () => {
                  await api(base, { method: 'DELETE' });
                  navigate('/projects', { replace: true });
                });
              }}
            >
              <p>This removes the project with all its scans, issues and ignore decisions. It cannot be undone.</p>
            </Confirm>
          )}
        </>
      )}
    </Load>
  );
}

function Keys({ p, created, onSeen }: { p: Project; created?: NewToken; onSeen: () => void }) {
  const tokens = useApi<Token[] | null>('/tokens');
  const { reload } = tokens;
  useEffect(() => {
    if (created) reload();
  }, [created, reload]);
  return (
    <>
      {created && <Reveal t={created} forProject onClose={onSeen} />}
      <p className="intro">Keys that can send reports for this project. Some also cover others: the scope says which.</p>
      <Load of={tokens} rows={3}>
        {(d) => {
          const mine = (d ?? []).filter((t) => inScope(p, { project: t.project ?? null, environment: t.environment ?? null }));
          return mine.length ? (
            <TokenTable tokens={mine} onRevoked={reload} />
          ) : (
            <Empty title="No key covers this project">
              <p>Create a scan key to send reports from CI or from your own machine.</p>
            </Empty>
          );
        }}
      </Load>
    </>
  );
}

function GitHubIssues({ p, base, onClose, reload }: { p: Project; base: string; onClose: () => void; reload: () => void }) {
  const allow = p.githubIssues !== 'confirmed';
  const { busy, error, onSubmit } = useSubmit(async () => {
    await api(base, { method: 'PATCH', body: { githubIssues: allow } });
    onClose();
    reload();
  });
  return (
    <Dialog title={allow ? 'Allow GitHub issues?' : 'Stop GitHub issues?'} onClose={onClose}>
      <form onSubmit={onSubmit}>
        {allow ? (
          <p>
            Members of this project can then open issues in <b className="break">{p.repoUrl}</b> with the token of the server. Everyone who can read that repository can read them, so check that it is the right one.
          </p>
        ) : (
          <p>Nobody can open new issues in the repository from Wardori. Issues on GitHub stay, and so do the links to them.</p>
        )}
        {error && <ErrorBox error={error} />}
        <footer>
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button className="btn primary" disabled={busy}>
            {allow ? 'Allow' : 'Stop'}
          </button>
        </footer>
      </form>
    </Dialog>
  );
}

function EditProject({ p, base, onClose, reload }: { p: Project; base: string; onClose: () => void; reload: () => void }) {
  const { busy, error, onSubmit } = useSubmit(async (f) => {
    const environment = String(f.get('environment'));
    const branch = String(f.get('branch')).trim();
    if (environment === p.environment && branch === (p.branch ?? '')) return onClose();
    await api(base, { method: 'PATCH', body: { environment, branch } });
    onClose();
    reload();
  });
  return (
    <Dialog title={`Edit ${p.name}`} onClose={onClose}>
      <form onSubmit={onSubmit}>
        <Field label="Environment" hint="Access is also given by environment, so a change can let other people see this project and hide it from some. You need the member role in both environments.">
          {(id, h) => <EnvSelect id={id} value={p.environment} hint={h} />}
        </Field>
        <Field label="Branch" hint="Leave empty to use the repository's default branch.">
          {(id, h) => <input id={id} name="branch" defaultValue={p.branch} aria-describedby={h} autoComplete="off" />}
        </Field>
        {error && <ErrorBox error={error} />}
        <footer>
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button className="btn primary" disabled={busy}>
            Save
          </button>
        </footer>
      </form>
    </Dialog>
  );
}

function Scans({ scans, project }: { scans: ReturnType<typeof useApi<Scan[] | null>>; project: Project }) {
  const canScan = useFlag('manualScan');
  const canUpload = useFlag('reportUpload');
  const push = `wardori scan --push --project ${shellQuote(project.name)}${project.environment && ` --env ${project.environment}`}`;
  return (
    <Load of={scans}>
      {(data) =>
        !data?.length ? (
          <Empty title="No scans yet">
            {project.repoUrl ? (
              <p>{canScan ? 'Choose “Scan now” to scan the repository.' : 'An administrator turned off scans by hand. Other scans of this project show up here.'}</p>
            ) : !canUpload ? (
              <p>An administrator turned off reports from CI, so this project cannot get one now.</p>
            ) : (
              <>
                <p>Run this in the project directory:</p>
                <div className="cmd">
                  <code>{push}</code>
                  <Copy text={push} />
                </div>
              </>
            )}
          </Empty>
        ) : (
          <ul className="scans">
            {data.map((s, k) => (
              <ScanItem key={s.id} s={s} open={k === 0} />
            ))}
          </ul>
        )
      }
    </Load>
  );
}

function ScanItem({ s, open }: { s: Scan; open: boolean }) {
  const runs = s.scanners ?? [];
  const summary = summarizeScan(s);
  const took = s.finishedAt ? new Date(s.finishedAt).getTime() - new Date(s.createdAt).getTime() : null;
  return (
    <li>
      <details open={open || s.status === 'failed' || summary.incomplete}>
        <summary>
          {summary.badge.icon ? (
            <span className={`state ${summary.badge.cls}`}>
              <Icon name={summary.badge.icon} />
              {summary.badge.label}
            </span>
          ) : (
            <span className="muted">{summary.badge.label}</span>
          )}
          <span className="scan-meta">
            <Time at={s.createdAt} />
            <span>{s.trigger}</span>
            {s.branch && <span className="mono">{s.branch}</span>}
            {s.commit && <span className="mono">{s.commit.slice(0, 8)}</span>}
            {took !== null && took >= 0 && <span>took {duration(took)}</span>}
          </span>
          {s.status === 'done' && <SevCounts counts={s.counts} />}
        </summary>
        {s.error && (
          <div className="notice bad">
            <Icon name="issues" />
            <p className="prose">{s.error}</p>
          </div>
        )}
        {summary.notes.length > 0 && (
          <div className="notice bad">
            <Icon name="issues" />
            <p className="prose">{summary.notes.map((n) => n.trim()).filter(Boolean).join(' ') || 'The scan recorded warnings.'}</p>
          </div>
        )}
        {runs.length > 0 ? (
          <ul className="runs">
            {runs.map((r, k) => (
              <Run key={`${r.name}${k}`} r={r} />
            ))}
          </ul>
        ) : (
          !s.error && summary.notes.length === 0 && <p className="muted">{s.finishedAt ? 'No scanner results were recorded.' : 'Results appear here when the scan ends.'}</p>
        )}
      </details>
    </li>
  );
}

function Run({ r }: { r: ScannerRun }) {
  const badge = runBadge(r);
  return (
    <li className={badge.cls}>
      <span className={`state ${badge.cls}`}>
        {badge.icon && <Icon name={badge.icon} />}
        {badge.label}
      </span>
      <b>
        {r.name} <small className="mono">{r.version}</small>
      </b>
      <span>{(r.kinds ?? []).map((k) => kindLabel(k)).join(', ')}</span>
      <span className="num">{r.status === 'skipped' ? '' : duration(r.durationMs)}</span>
      {r.error && <p className="mono break">{r.error.trim() || 'Scanner reported warnings.'}</p>}
    </li>
  );
}

const LIMIT = 100;
function Packages({ base }: { base: string }) {
  const [text, setText] = useState('');
  const [view, setView] = useState({ q: '', offset: 0 });
  useEffect(() => {
    const t = setTimeout(() => setView((v) => (v.q === text.trim() ? v : { q: text.trim(), offset: 0 })), 300);
    return () => clearTimeout(t);
  }, [text]);
  const data = useApi<Page<Package>>(`${base}/packages?${new URLSearchParams({ q: view.q, limit: String(LIMIT), offset: String(view.offset) })}`);
  return (
    <>
      <div className="filters">
        <label className="searchbox">
          <Icon name="search" />
          <input type="search" aria-label="Search packages" placeholder="Search packages" value={text} onChange={(e) => setText(e.target.value)} />
        </label>
        {data.data && (
          <span className="count" role="status">
            {plural(data.data.total, 'package')}
          </span>
        )}
      </div>
      <Load of={data}>
        {(d) =>
          !d.items?.length ? (
            <Empty title={view.q ? 'No package matches' : 'No packages recorded'}>{!view.q && <p>They are listed after a scan that covers dependencies.</p>}</Empty>
          ) : (
            <>
              <table className="list packages">
                <thead>
                  <tr>
                    <th scope="col">Package</th>
                    <th scope="col">Version</th>
                    <th scope="col">Licence</th>
                    <th scope="col">Used as</th>
                    <th scope="col">Declared in</th>
                  </tr>
                </thead>
                <tbody>
                  {d.items.map((p, k) => (
                    <tr key={k}>
                      <td className="main">
                        <span className="mono break">{p.name}</span>
                        <small>{p.ecosystem}</small>
                      </td>
                      <td className="mono break" data-l="Version">{p.version}</td>
                      <td data-l="Licence">{p.licenses?.length ? p.licenses.join(', ') : <span className="muted">Not known</span>}</td>
                      <td data-l="Used as">
                        {cap(p.direct ? 'direct' : 'transitive')}
                        {p.dev && ', development'}
                      </td>
                      <td className="mono break" data-l="File">{p.file || '–'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              <Pager total={d.total} limit={LIMIT} offset={view.offset} onChange={(offset) => setView((v) => ({ ...v, offset }))} />
            </>
          )
        }
      </Load>
    </>
  );
}
