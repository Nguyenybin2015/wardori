import { useId } from 'react';
import { inScope, type Scope } from '../../access';
import { useApi, type Environment, type Project } from '../../api';
import { Env, Icon, plural } from '../../ui';

export type ScopeDraft = { mode: 'all' | 'one' | 'prefix'; name: string; environment: string };
export const ALL: ScopeDraft = { mode: 'all', name: '', environment: '' };

export function toScope(d: ScopeDraft): Scope {
  const name = d.name.trim();
  return { project: d.mode === 'all' ? null : d.mode === 'one' ? name : `${name.replace(/\*+$/, '')}*`, environment: d.environment || null };
}
export const isComplete = (d: ScopeDraft) => d.mode === 'all' || d.name.trim().replace(/\*+$/, '') !== '';

export function ScopeFields({ value, onChange, projects }: { value: ScopeDraft; onChange: (d: ScopeDraft) => void; projects: Project[] }) {
  const id = useId();
  const envs = useApi<Environment[] | null>('/environments');
  const names = [...new Set(projects.map((p) => p.name))].sort();
  return (
    <>
      <div className="pair">
        <div className="field">
          <label htmlFor={`${id}m`}>Projects</label>
          <select id={`${id}m`} value={value.mode} onChange={(e) => onChange({ ...value, mode: e.target.value as ScopeDraft['mode'], name: '' })}>
            <option value="all">All projects</option>
            <option value="one">One project</option>
            <option value="prefix">Name starts with…</option>
          </select>
        </div>
        <div className="field">
          <label htmlFor={`${id}e`}>Environment</label>
          <select id={`${id}e`} value={value.environment} onChange={(e) => onChange({ ...value, environment: e.target.value })}>
            <option value="">All environments</option>
            {(envs.data ?? []).map((e) => (
              <option key={e.name}>{e.name}</option>
            ))}
          </select>
        </div>
      </div>
      {value.mode !== 'all' && (
        <div className="field">
          <label htmlFor={`${id}n`}>{value.mode === 'one' ? 'Project name' : 'Start of the name'}</label>
          <input id={`${id}n`} value={value.name} onChange={(e) => onChange({ ...value, name: e.target.value })} required maxLength={200} list={value.mode === 'one' ? `${id}l` : undefined} placeholder={value.mode === 'prefix' ? 'backend-' : undefined} autoComplete="off" />
          <datalist id={`${id}l`}>
            {names.map((n) => (
              <option key={n} value={n} />
            ))}
          </datalist>
        </div>
      )}
    </>
  );
}

export function ScopeText({ project, environment }: Scope) {
  return (
    <span className="scope">
      {project === null ? 'All projects' : <span className="mono break">{project}</span>} {environment === '' ? 'with ' : 'in '}
      {environment === null ? 'all environments' : <Env name={environment} />}
    </span>
  );
}

/** Which of today's projects a scope covers. */
export function Matches({ scope, projects }: { scope: Scope; projects: Project[] }) {
  const hit = projects.filter((p) => inScope(p, scope));
  if (!hit.length)
    return (
      <p className="warn">
        <Icon name="issues" />
        <span>No project matches this now. It takes effect when one does. Check the spelling: upper and lower case count.</span>
      </p>
    );
  const shown = hit.slice(0, 5).map((p) => (p.environment ? `${p.name} (${p.environment})` : p.name));
  return (
    <p>
      Covers {plural(hit.length, 'project')} now: {shown.join(', ')}
      {hit.length > 5 && ` and ${hit.length - 5} more`}.
    </p>
  );
}
