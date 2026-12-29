import { useEffect, useState } from 'react';
import { envLabel, withEnv } from '../access';
import { apiText, useApi, type Project, type Upgrade, type UpgradeList } from '../api';
import { AI_EXPORT_PRIVACY } from '../ai-export';
import { Link, navigate, useLocation } from '../router';
import { useFlag } from '../session';
import { Empty, Env, EnvPicker, Icon, Load, n, PageHead, Pager, plural, Sev, SevCounts } from '../ui';

const LIMIT = 50;

export function UpgradesPage() {
  const { search } = useLocation();
  const get = (k: string) => search.get(k) ?? '';
  const project = get('project');
  const environment = get('environment');
  const q = get('q');
  const page = Math.max(1, Math.floor(Number(get('page'))) || 1);
  const query = new URLSearchParams();
  for (const [k, v] of Object.entries({ project, environment, q })) if (v) query.set(k, v);
  const scope = new URLSearchParams(query);
  scope.delete('q');
  query.set('limit', String(LIMIT));
  query.set('offset', String((page - 1) * LIMIT));
  const list = useApi<UpgradeList>(`/upgrades?${query}`);
  const projects = useApi<Project[] | null>(withEnv('/projects', environment));
  const aiExport = useFlag('aiExport');

  const set = (change: Record<string, string>, replace = false) => {
    const next = new URLSearchParams(search);
    for (const [k, v] of Object.entries({ page: '', ...change })) {
      if (v) next.set(k, v);
      else next.delete(k);
    }
    navigate(`/upgrades${next.size ? `?${next}` : ''}`, { replace, keepScroll: !('page' in change) });
  };
  const [text, setText] = useState(q);
  useEffect(() => setText(q), [q]);
  useEffect(() => {
    if (text.trim() === q) return;
    const t = setTimeout(() => set({ q: text.trim() }, true), 300);
    return () => clearTimeout(t);
  });
  const clear = () => {
    setText('');
    set({ q: '', project: '' });
  };

  return (
    <>
      <PageHead title="Upgrades">
        <EnvPicker drop={['project', 'page']} />
      </PageHead>
      {aiExport && <CopyForAI key={String(scope)} path={`/upgrades/ai-markdown${scope.size ? `?${scope}` : ''}`} />}
      <div className="filters" role="search" aria-label="Filter upgrades">
        <label className="searchbox">
          <Icon name="search" />
          <input type="search" aria-label="Search upgrades" placeholder="Package, CVE or file" value={text} onChange={(e) => setText(e.target.value)} />
        </label>
        <select aria-label="Project" value={project} onChange={(e) => set({ project: e.target.value })}>
          <option value="">All projects</option>
          {(projects.data ?? []).map((p) => (
            <option key={p.id} value={p.id}>
              {p.name} ({envLabel(p.environment)})
            </option>
          ))}
          {project && !projects.data?.some((p) => String(p.id) === project) && <option value={project}>{projects.data ? 'Unknown project' : 'Loading…'}</option>}
        </select>
      </div>
      <Load of={list} rows={12}>
        {(d) => {
          const more = d.unfixable > 0 && `${plural(d.unfixable, 'more issue')} ${d.unfixable === 1 ? 'has' : 'have'} no fix yet.`;
          if (!d.items.length)
            return d.total > 0 ? (
              <Empty title="This page is past the end of the list">
                <button className="btn" onClick={() => set({ page: '' })}>
                  Go to the first page
                </button>
              </Empty>
            ) : (
              <Empty title={q || project ? 'No upgrade matches these filters' : 'No upgrades to make'}>
                {more && <p>{more}</p>}
                {(q || project) && (
                  <button className="btn" onClick={clear}>
                    Clear filters
                  </button>
                )}
              </Empty>
            );
          return (
            <>
              <div className="count-row">
                <p className="count" role="status">
                  <b>
                    {plural(d.total, 'upgrade')} {d.total === 1 ? 'fixes' : 'fix'} {plural(d.issues, 'issue')}
                  </b>
                  {more && `. ${more}`}
                </p>
              </div>
              <table className="list upgrades">
                <thead>
                  <tr>
                    <th scope="col" className="num">Score</th>
                    <th scope="col">Upgrade</th>
                    <th scope="col">Issues</th>
                    <th scope="col">Project</th>
                  </tr>
                </thead>
                <tbody>
                  {d.items.map((u) => (
                    <Row key={JSON.stringify([u.projectId, u.kind, u.ecosystem, u.name, u.version, u.file])} u={u} />
                  ))}
                </tbody>
              </table>
              <Pager total={d.total} limit={LIMIT} offset={(page - 1) * LIMIT} onChange={(o) => set({ page: o ? String(o / LIMIT + 1) : '' })} />
            </>
          );
        }}
      </Load>
    </>
  );
}

function Row({ u }: { u: Upgrade }) {
  const parent = !u.direct && u.path && u.path.length > 1 ? u.path[0] : '';
  return (
    <tr>
      <td className="num score">{n(u.score)}</td>
      <td className="main">
        <b className="break">{u.name}</b>{' '}
        <span className="mono break">{u.fixedVersion ? `${u.version} → ${u.fixedVersion}` : u.version}</span>
        {!u.fixedVersion && <small>No single version is known to fix all of them: see the issues.</small>}
        <small>
          <span className="mono">{u.file}</span>
        </small>
        {parent && (
          <small>
            Comes in through <span className="mono">{parent}</span>
          </small>
        )}
        {(u.kev || u.major) && (
          <div className="signals">
            {u.kev && <span className="tag kev">Known exploited</span>}
            {u.major && <span className="tag">Major version</span>}
          </div>
        )}
        <details className="inline">
          <summary>{plural(u.issues, 'issue')}</summary>
          <ul>
            {u.findings.map((f) => (
              <li key={f.id}>
                <Sev s={f.severity} /> <Link to={`/issues/${encodeURIComponent(f.id)}`}>{f.title || f.ruleId}</Link> <span className="mono">{f.ruleId}</span>
              </li>
            ))}
            {u.issues > u.findings.length && <li>and {n(u.issues - u.findings.length)} more</li>}
          </ul>
        </details>
      </td>
      <td>
        <SevCounts counts={u.counts} />
      </td>
      <td className="c-project">
        <Link to={`/projects/${encodeURIComponent(u.projectId)}`}>{u.projectName}</Link>
        <div>
          <Env name={u.environment} />
        </div>
      </td>
    </tr>
  );
}

function CopyForAI({ path }: { path: string }) {
  const [state, setState] = useState<'idle' | 'busy' | 'done' | 'failed'>('idle');
  const [message, setMessage] = useState('');
  const copy = async () => {
    setState('busy');
    setMessage('');
    try {
      const markdown = await apiText(path);
      await navigator.clipboard.writeText(markdown);
      setState('done');
      const part = /^These are the (\d+) most urgent of (\d+) upgrades\./m.exec(markdown.split('\n### ', 1)[0] ?? '');
      if (part) setMessage(`Copied the ${part[1]} most urgent of ${part[2]} upgrades. All of them would be too much for an AI at once: make these, scan again, then copy the next ones.`);
    } catch (e) {
      setState('failed');
      setMessage(e instanceof Error ? e.message : 'Could not copy the upgrades.');
    }
  };
  return (
    <>
      <div className="filters">
        <button type="button" className="btn" disabled={state === 'busy'} onClick={() => void copy()}>
          <Icon name="copy" />
          {{ idle: 'Copy for AI', busy: 'Preparing...', done: 'Copied', failed: 'Copy failed' }[state]}
        </button>
        <small className="muted">{AI_EXPORT_PRIVACY}</small>
      </div>
      {message && (
        <p className="muted" role={state === 'failed' ? 'alert' : 'status'}>
          {message}
        </p>
      )}
    </>
  );
}
