import { useEffect, useState } from 'react';
import { envLabel, withEnv } from '../access';
import { apiText, download, KINDS, REACHES, SEVERITIES, useApi, type Issue, type Page, type Project } from '../api';
import { AI_EXPORT_PRIVACY, aiExportPart, aiExportPath } from '../ai-export';
import { dueLabel } from '../features';
import { Link, navigate, useLocation } from '../router';
import { useFlag } from '../session';
import { cap, Empty, Env, EnvPicker, ErrorBox, Icon, kindLabel, Load, n, PageHead, Pager, plural, REACH, Sev, Time, useSubmit } from '../ui';

const LIMIT = 50;
const SORTS = { score: 'Priority score', severity: 'Severity', newest: 'Newest', expiry: 'Ignored until' } as const;

export function IssuesPage() {
  return (
    <>
      <PageHead title="Issues">
        <EnvPicker drop={['project']} />
      </PageHead>
      <IssueList />
    </>
  );
}

export const place = (i: Issue) => (i.package?.name ? `${i.package.name}@${i.package.version}` : i.location.file ? `${i.location.file}${i.location.startLine ? `:${i.location.startLine}` : ''}${i.location.commit ? ` (commit ${i.location.commit.slice(0, 7)})` : ''}` : (i.location.resource ?? ''));

/** Who answers for ignoring an issue. */
export function Owner({ i }: { i: Issue }) {
  if (i.ignoredBy === 'policy') return <span className="muted">Policy file</span>;
  if (i.ignoredBy === 'rule') return <span className="muted">Rule</span>;
  if (!i.owner) return <span className="muted">No owner</span>;
  return (
    <>
      <span className="break">{i.owner.email}</span>
      {!i.owner.hasAccess && <span className="tag vuln">No longer has access</span>}
    </>
  );
}

export function Due({ i }: { i: Issue }) {
  const label = dueLabel(i.dueAt, new Date());
  if (!i.dueAt || !label) return <span className="muted">No deadline</span>;
  return (
    <time dateTime={i.dueAt} title={new Date(i.dueAt).toLocaleString('en-GB', { dateStyle: 'medium', timeStyle: 'short' })} className={i.overdue ? 'tag vuln' : undefined}>
      {label}
    </time>
  );
}

/** All filter state lives in the URL, so a view can be shared and survives going back. */
export function IssueList({ projectId }: { projectId?: string }) {
  const { path, search } = useLocation();
  const environment = projectId ? '' : (search.get('environment') ?? '');
  const projects = useApi<Project[] | null>(projectId ? null : withEnv('/projects', environment));
  const list = (k: string, allowed: readonly string[]) => (search.get(k) ?? '').split(',').filter((v) => allowed.includes(v));
  const one = <T extends string>(k: string, allowed: readonly T[], fallback: T) => allowed.find((v) => v === search.get(k)) ?? fallback;
  const severity = list('severity', SEVERITIES);
  const kind = list('kind', KINDS);
  const status = one('status', ['open', 'ignored', 'fixed'], 'open');
  const owners = useFlag('riskOwner') && status === 'ignored';
  const expiring = owners ? one('expiring', ['', '30', 'never'], '') : '';
  const sorts = (Object.keys(SORTS) as (keyof typeof SORTS)[]).filter((s) => owners || s !== 'expiry');
  const bySort = expiring ? 'expiry' : 'score';
  const sort = one('sort', sorts, bySort);
  const reach = one('reach', ['', ...REACHES], '');
  const project = projectId ?? search.get('project') ?? '';
  const q = search.get('q') ?? '';
  const kev = search.get('kev') === '1';
  const keys = search.get('key') === 'active';
  const checksKeys = useFlag('checkKeys') || keys;
  const fixable = search.get('fixable') === '1';
  const deadlines = useFlag('sla') && status === 'open';
  const overdue = deadlines && search.get('overdue') === '1';
  const page = Math.max(1, Math.floor(Number(search.get('page'))) || 1);

  const set = (changes: Record<string, string>, replace = false) => {
    const next = new URLSearchParams(search);
    if (!('page' in changes)) next.delete('page');
    for (const [k, v] of Object.entries(changes)) v ? next.set(k, v) : next.delete(k);
    const s = next.toString().replaceAll('%2C', ',');
    navigate(path + (s && `?${s}`), { replace, keepScroll: !('page' in changes) });
  };
  const toggle = (k: string, current: string[], v: string) => set({ [k]: (current.includes(v) ? current.filter((x) => x !== v) : [...current, v]).join(',') });

  const query = new URLSearchParams({ status, sort });
  for (const [k, v] of Object.entries({ project, environment, severity: severity.join(), kind: kind.join(), reach, q, kev: kev ? '1' : '', key: keys ? 'active' : '', fixable: fixable ? '1' : '', overdue: overdue ? '1' : '', expiring })) if (v) query.set(k, v);
  const data = useApi<Page<Issue>>(`/findings?${query}&limit=${LIMIT}&offset=${(page - 1) * LIMIT}`);

  const [showMore, setShowMore] = useState(false);
  const active = severity.length + kind.length + Number(kev) + Number(keys) + Number(fixable) + Number(overdue) + Number(Boolean(expiring)) + Number(Boolean(reach));
  const [text, setText] = useState(q);
  useEffect(() => setText(q), [q]);
  useEffect(() => {
    if (text.trim() === q) return;
    const t = setTimeout(() => set({ q: text.trim() }, true), 300);
    return () => clearTimeout(t);
  });
  const filtered = severity.length + kind.length > 0 || Boolean(reach || q || kev || keys || fixable || overdue || expiring || (!projectId && project));
  const clear = () => {
    setText('');
    navigate(withEnv(path + (status === 'open' ? '' : `?status=${status}`), environment), { keepScroll: true });
  };

  const canExport = useFlag('export');
  const aiExport = useFlag('aiExport');
  const [aiState, setAiState] = useState<'idle' | 'busy' | 'done' | 'failed'>('idle');
  const [aiError, setAiError] = useState('');
  const [aiPart, setAiPart] = useState({ path: '', text: '' });
  const copyForAI = async () => {
    const path = aiExportPath(projectId ?? project, environment);
    setAiState('busy');
    setAiPart({ path, text: '' });
    setAiError('');
    try {
      const markdown = await apiText(path);
      await navigator.clipboard.writeText(markdown);
      setAiState('done');
      setAiPart({ path, text: aiExportPart(markdown) });
    } catch (e) {
      setAiState('failed');
      setAiError(e instanceof Error ? e.message : 'Could not copy the issue export.');
    }
  };

  return (
    <>
      {aiExport && status === 'open' && (
        <div className="filters">
          <button type="button" className="btn" disabled={aiState === 'busy'} onClick={() => void copyForAI()}>
            <Icon name="copy" />
            {aiState === 'busy' ? 'Preparing...' : aiState === 'done' ? 'Copied' : aiState === 'failed' ? 'Copy failed' : 'Copy for AI'}
          </button>
          <small className="muted">{AI_EXPORT_PRIVACY}</small>
        </div>
      )}
      {status === 'open' && aiPart.text && aiPart.path === aiExportPath(projectId ?? project, environment) && (
        <p className="muted" role="status">
          {aiPart.text}
        </p>
      )}
      {aiError && <p className="muted" role="alert">{aiError}</p>}
      <div className="filters" role="search" aria-label="Filter issues">
        <div className="seg" role="group" aria-label="Status">
          {(['open', 'ignored', 'fixed'] as const).map((s) => (
            <button key={s} aria-pressed={status === s} onClick={() => set({ status: s === 'open' ? '' : s, expiring: '', ...(sort === 'expiry' && { sort: '' }) })}>
              {cap(s)}
            </button>
          ))}
        </div>
        <label className="searchbox">
          <Icon name="search" />
          <input type="search" aria-label="Search issues" placeholder="CVE, package, rule or file" value={text} onChange={(e) => setText(e.target.value)} />
        </label>
        {!projectId && (
          <select aria-label="Project" value={project} onChange={(e) => set({ project: e.target.value })}>
            <option value="">All projects</option>
            {(projects.data ?? []).map((p) => (
              <option key={p.id} value={p.id}>
                {p.name} ({envLabel(p.environment)})
              </option>
            ))}
            {project && !projects.data?.some((p) => String(p.id) === project) && <option value={project}>{projects.loading ? 'Loading…' : 'Unknown project'}</option>}
          </select>
        )}
        <select aria-label="Sort by" value={sort} onChange={(e) => set({ sort: e.target.value === bySort ? '' : e.target.value })}>
          {sorts.map((v) => (
            <option key={v} value={v}>
              Sort: {SORTS[v]}
            </option>
          ))}
        </select>
        <button className="btn more" aria-expanded={showMore} onClick={() => setShowMore(!showMore)}>
          <Icon name="settings" />
          {active ? `Filters (${active})` : 'Filters'}
        </button>
      </div>
      <div className={`filters second ${showMore ? 'shown' : ''}`}>
        <div className="chips" role="group" aria-label="Severity">
          {SEVERITIES.map((s) => (
            <button key={s} className="chip" aria-pressed={severity.includes(s)} onClick={() => toggle('severity', severity, s)}>
              <Sev s={s} />
            </button>
          ))}
        </div>
        <div className="chips" role="group" aria-label="Type">
          {KINDS.map((k) => (
            <button key={k} className="chip" aria-pressed={kind.includes(k)} onClick={() => toggle('kind', kind, k)}>
              {kindLabel(k)}
            </button>
          ))}
        </div>
        <div className="chips" role="group" aria-label="More">
          <button className="chip" aria-pressed={kev} onClick={() => set({ kev: kev ? '' : '1' })}>
            Known exploited
          </button>
          {checksKeys && (
            <button className="chip" aria-pressed={keys} onClick={() => set({ key: keys ? '' : 'active' })}>
              Keys that still work
            </button>
          )}
          <button className="chip" aria-pressed={fixable} onClick={() => set({ fixable: fixable ? '' : '1' })}>
            Fix available
          </button>
          {deadlines && (
            <button className="chip" aria-pressed={overdue} onClick={() => set({ overdue: overdue ? '' : '1' })}>
              Overdue
            </button>
          )}
          {owners && (
            <>
              <button className="chip" aria-pressed={expiring === '30'} onClick={() => set({ expiring: expiring === '30' ? '' : '30' })}>
                Ends in 30 days
              </button>
              <button className="chip" aria-pressed={expiring === 'never'} onClick={() => set({ expiring: expiring === 'never' ? '' : 'never' })}>
                No end date
              </button>
            </>
          )}
          <select aria-label="Reachability" value={reach} onChange={(e) => set({ reach: e.target.value })}>
            <option value="">Any reachability</option>
            {REACHES.map((r) => (
              <option key={r} value={r}>
                {REACH[r].label}
              </option>
            ))}
          </select>
          {filtered && (
            <button className="link-btn" onClick={clear}>
              Clear filters
            </button>
          )}
        </div>
      </div>
      <Load of={data} rows={12}>
        {(d) => {
          const items = d.items ?? [];
          if (!items.length)
            return d.total > 0 ? (
              <Empty title="This page is past the end of the list">
                <button className="btn" onClick={() => set({ page: '' })}>
                  Go to the first page
                </button>
              </Empty>
            ) : filtered ? (
              <Empty title="No issue matches these filters">
                <button className="btn" onClick={clear}>
                  Clear filters
                </button>
              </Empty>
            ) : (
              <Empty title={`No ${status} issues`}>
                {environment && <p>Only one environment is shown.</p>}
                {status === 'open' && <p>Check the scans of a project to be sure that every scanner succeeded.</p>}
              </Empty>
            );
          return (
            <>
              <div className="count-row">
                <p className="count" role="status">
                  {plural(d.total, 'issue')}
                </p>
                {canExport && <Export key={String(query)} query={String(query)} />}
              </div>
              <table className="list issues">
                <thead>
                  <tr>
                    <th scope="col" className="num">Score</th>
                    <th scope="col">Severity</th>
                    <th scope="col">Issue</th>
                    <th scope="col">Signals</th>
                    {!projectId && <th scope="col">Project</th>}
                    <th scope="col">{owners ? 'Ignored' : status === 'fixed' ? 'Fixed' : 'First seen'}</th>
                    {deadlines && <th scope="col">Fix by</th>}
                  </tr>
                </thead>
                <tbody>
                  {items.map((i) => (
                    <IssueRow key={i.id} i={i} project={!projectId} deadline={deadlines} owner={owners} />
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

/** Saves all issues that match the filters, not only the page on screen. */
function Export({ query }: { query: string }) {
  const { busy, error, onSubmit } = useSubmit(async (f) => download(`/findings/export?format=${f.get('format')}&${query}`));
  return (
    <>
      {(['CSV', 'HTML'] as const).map((f) => (
        <form key={f} onSubmit={onSubmit}>
          <input type="hidden" name="format" value={f.toLowerCase()} />
          <button className="link-btn" disabled={busy}>
            Export {f}
          </button>
        </form>
      ))}
      {error && <ErrorBox error={error} />}
    </>
  );
}

function IssueRow({ i, project, deadline, owner }: { i: Issue; project: boolean; deadline: boolean; owner: boolean }) {
  const reach = i.reachability && i.reachability !== 'unknown' ? REACH[i.reachability] : null;
  return (
    <tr>
      <td className="num score">{n(i.score)}</td>
      <td className="c-sev">
        <Sev s={i.severity} />
      </td>
      <td className="main">
        <Link to={`/issues/${encodeURIComponent(i.id)}`}>{i.title}</Link>
        <small>
          {kindLabel(i.kind)} <span className="mono">{place(i)}</span>
          {i.ruleId !== i.title && <span className="mono rule">{i.ruleId}</span>}
        </small>
      </td>
      <td className="signals">
        {i.kev && <span className="tag kev">Known exploited</span>}
        {i.keyCheck?.status === 'active' && <span className="tag kev">Key still works</span>}
        {reach && (
          <span className="tag" title={reach.help}>
            {reach.label}
          </span>
        )}
        {i.package?.fixedVersion && <span className="tag fix">Fix {i.package.fixedVersion}</span>}
      </td>
      {project && (
        <td className="c-project">
          <Link to={`/projects/${encodeURIComponent(i.projectId)}`}>{i.projectName}</Link>
          <div>
            <Env name={i.environment} />
          </div>
        </td>
      )}
      {owner ? (
        <td className="c-owner">
          {i.ignoreUntil ? <>Until <Time at={i.ignoreUntil} date /></> : 'No end date'}
          <div>
            <Owner i={i} />
          </div>
        </td>
      ) : (
        <td className="c-time">
          <Time at={i.status === 'fixed' ? i.fixedAt : i.firstSeen} />
        </td>
      )}
      {deadline && (
        <td className="c-time">
          <Due i={i} />
        </td>
      )}
    </tr>
  );
}
