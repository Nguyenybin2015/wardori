import type { Scope } from './access';
import type { Project } from './api';

export type ScopeDraft = { mode: 'all' | 'one' | 'prefix'; name: string; environment: string };
export const ALL: ScopeDraft = { mode: 'all', name: '', environment: '' };
export const GROUP_EXTERNAL_NAME_MAX = 200;
const UNASSIGNED = '-';

export function projectTokenScope(project: Pick<Project, 'name' | 'environment'>): Scope {
  return { project: project.name, environment: project.environment };
}

export function toScope(d: ScopeDraft): Scope {
  const name = d.name.trim();
  const environment = d.environment === UNASSIGNED ? '' : d.environment || null;
  return {
    project: d.mode === 'all' ? null : d.mode === 'one' ? name : `${name.replace(/\*+$/, '')}*`,
    environment,
  };
}

export function validateScopeDraft(d: ScopeDraft): string | null {
  if (d.mode === 'all') return null;
  const name = d.name.trim();
  if (d.mode === 'one') {
    if (!name) return 'Enter a project name.';
    if (name.includes('*')) return 'A single project name cannot contain *. Use “Name starts with…” for a prefix.';
    return null;
  }
  const prefix = name.replace(/\*+$/, '');
  if (!prefix) return 'Enter the start of the project name.';
  if (prefix.includes('*')) return '* is only allowed at the end of a project prefix.';
  return null;
}

export function isComplete(d: ScopeDraft): boolean {
  return validateScopeDraft(d) === null;
}
