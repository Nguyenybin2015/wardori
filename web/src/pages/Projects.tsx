import { useState } from 'react';
import { envLabel, UNASSIGNED, withEnv } from '../access';
import { api, useApi, type Environment, type Project } from '../api';
import { Link, navigate, useLocation } from '../router';
import { projectCreateError, projectScanBadge, staleLabel } from '../scanState';
import { useFlag, useSession } from '../session';
import { Dialog, Empty, Env, EnvPicker, ErrorBox, Field, Icon, Load, n, PageHead, SevCounts, Time, useSubmit } from '../ui';
import { NoAccess } from './Overview';

export function ScanState({ status, partial }: { status?: string; partial?: boolean }) {
  const badge = projectScanBadge({ lastScanStatus: status, lastScanPartial: partial });
  if (!badge.icon) return <span className="muted">{badge.label}</span>;
  return (
    <span className={`state ${badge.cls}`}>
      <Icon name={badge.icon} />
      {badge.label}
    </span>
  );
}

export function Stale({ p }: { p: Project }) {
  const label = staleLabel(p, new Date());
  return label ? (
    <span className="state bad">
      <Icon name="issues" />
      {label}
    </span>
  ) : null;
}

export function ProjectsPage() {
  const { user } = useSession();
  const upload = useFlag('reportUpload');
  const { search } = useLocation();
  const env = search.get('environment') ?? '';
  const stale = search.get('stale') === '1';
  const list = useApi<Project[] | null>(withEnv(stale ? '/projects?stale=1' : '/projects', env));
  const [q, setQ] = useState('');
  const adding = search.has('new') && user.canCreateProjects;
  const add = () => navigate(withEnv(`/projects?new=1${stale ? '&stale=1' : ''}`, env), { keepScroll: true });
  return (
    <>
      <PageHead title="Projects">
        <EnvPicker />
        {user.canCreateProjects && (
          <button className="btn primary" onClick={add}>
            Add a project
          </button>
        )}
      </PageHead>
      {stale && (
        <div className="filters">
          <span>Only projects that were not scanned lately.</span>
          <Link className="btn" to={withEnv('/projects', env)}>
            Show all projects
          </Link>
        </div>
      )}
      <Load of={list}>
        {(data) => {
          const all = data ?? [];
          if (!all.length && list.loading) return null; // the answer to an earlier filter
          if (!all.length)
            return stale ? (
              <Empty title="No project has waited too long for a scan" />
            ) : env ? (
              <Empty title="No projects in this environment">
                <Link className="btn" to="/projects">
                  Show all environments
                </Link>
              </Empty>
            ) : user.role === 'none' && !user.canCreateProjects ? (
              <NoAccess />
            ) : (
              <Empty title="No projects yet">
                <p>
                  Add a Git repository here{upload && <>, or run <code>wardori scan --push</code> in a project directory to create one</>}.
                </p>
              </Empty>
            );
          const shown = all.filter((p) => `${p.name} ${p.repoUrl ?? ''}`.toLowerCase().includes(q.trim().toLowerCase()));
          return (
            <>
              <div className="filters">
                <label className="searchbox">
                  <Icon name="search" />
                  <input type="search" aria-label="Filter projects by name" placeholder="Filter by name" value={q} onChange={(e) => setQ(e.target.value)} />
                </label>
                <span className="count" role="status">
                  {n(shown.length)} of {n(all.length)}
                </span>
              </div>
              {shown.length === 0 ? (
                <Empty title="No project matches">
                  <button className="btn" onClick={() => setQ('')}>
                    Clear the filter
                  </button>
                </Empty>
              ) : (
                <table className="list projects">
                  <thead>
                    <tr>
                      <th scope="col">Project</th>
                      <th scope="col">Environment</th>
                      <th scope="col" className="num">Top score</th>
                      <th scope="col">Open issues</th>
                      <th scope="col">Branch</th>
                      <th scope="col">Scan</th>
                      <th scope="col">Last complete scan</th>
                    </tr>
                  </thead>
                  <tbody>
                    {shown.map((p) => (
                      <tr key={p.id}>
                        <td className="main">
                          <Link to={`/projects/${encodeURIComponent(p.id)}`}>{p.name}</Link>
                          <small>{p.repoUrl || (!p.lastScanAt ? 'Waiting for the first push' : p.targetType === 'image' ? 'Container image, pushed from the CLI' : 'Pushed from the CLI')}</small>
                        </td>
                        <td>
                          <Env name={p.environment} />
                        </td>
                        <td className="num" data-l="Top score">{n(p.score)}</td>
                        <td>{p.lastScanAt ? <SevCounts counts={p.open} /> : <span className="muted">Not known</span>}</td>
                        <td className="mono" data-l="Branch">{p.branch || '–'}</td>
                        <td>
                          <ScanState status={p.lastScanStatus} partial={p.lastScanPartial} />
                        </td>
                        <td data-l="Scanned">
                          {(p.lastScanAt || !p.stale) && <Time at={p.lastScanAt} />}
                          <Stale p={p} />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </>
          );
        }}
      </Load>
      {adding && <AddProject env={env} onClose={() => navigate(withEnv(stale ? '/projects?stale=1' : '/projects', env), { replace: true, keepScroll: true })} />}
    </>
  );
}

export function EnvSelect({ id, value, hint }: { id: string; value: string; hint?: string }) {
  const envs = useApi<Environment[] | null>('/environments');
  const [picked, setPicked] = useState(value);
  const names = (envs.data ?? []).map((e) => e.name);
  return (
    <select id={id} name="environment" value={picked} onChange={(e) => setPicked(e.target.value)} aria-describedby={hint}>
      <option value="">{envLabel('')}</option>
      {(names.includes(picked) || !picked ? names : [picked, ...names]).map((e) => (
        <option key={e}>{e}</option>
      ))}
    </select>
  );
}

function AddProject({ env, onClose }: { env: string; onClose: () => void }) {
  const { busy, error, onSubmit } = useSubmit(async (f) => {
    const val = (k: string) => String(f.get(k) ?? '').trim();
    const body = { name: val('name'), repoUrl: val('repoUrl'), branch: val('branch'), environment: val('environment') };
    const p = await api<Project>('/projects', { method: 'POST', body }).catch((e: unknown) => {
      throw projectCreateError(e);
    });
    navigate(`/projects/${encodeURIComponent(p.id)}/scans`, { replace: true });
  });
  return (
    <Dialog title="Add a project" onClose={onClose}>
      <form onSubmit={onSubmit}>
        <Field label="Name">{(id) => <input id={id} name="name" required maxLength={200} autoComplete="off" />}</Field>
        <Field label="Environment" hint="The same application in two environments is two projects.">
          {(id, h) => <EnvSelect id={id} value={env === UNASSIGNED ? '' : env} hint={h} />}
        </Field>
        <Field label="Repository URL" hint="An https address the server can clone. Leave empty if you will push reports from the CLI.">
          {(id, h) => <input id={id} name="repoUrl" type="url" pattern="https://.+" title="An address that starts with https://" placeholder="https://github.com/acme/api" aria-describedby={h} autoComplete="off" />}
        </Field>
        <Field label="Branch" hint="Leave empty to use the repository's default branch.">
          {(id, h) => <input id={id} name="branch" aria-describedby={h} autoComplete="off" />}
        </Field>
        {error && <ErrorBox error={error} />}
        <footer>
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button className="btn primary" disabled={busy}>
            {busy ? 'Adding…' : 'Add project'}
          </button>
        </footer>
      </form>
    </Dialog>
  );
}
