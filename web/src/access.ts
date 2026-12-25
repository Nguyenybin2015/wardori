import type { Project, Role } from './api';

/** null = everything; environment "" = projects without one. A project is an exact name, or a prefix that ends in *. */
export interface Scope {
  project: string | null;
  environment: string | null;
}

export function inScope(p: Pick<Project, 'name' | 'environment'>, s: Scope) {
  const name = s.project === null || (s.project.endsWith('*') ? p.name.startsWith(s.project.slice(0, -1)) : p.name === s.project);
  return name && (s.environment === null || p.environment === s.environment);
}

export function describeScope({ project, environment }: Scope): string {
  const env = environment ? `${environment} ` : '';
  const without = environment === '' ? ' without an environment' : '';
  if (project === null || project === '*') return environment === null ? 'every project in every environment' : `every ${env}project${without}`;
  if (project.endsWith('*')) return `every ${env}project${without} whose name starts with “${project.slice(0, -1)}”`;
  return without ? `project ${project}${without}` : `project ${project} in ${environment ?? 'every environment'}`;
}

const VERB: Record<Role, string> = {
  none: 'gets nothing in',
  viewer: 'can read',
  developer: 'can start scans in',
  member: 'can ignore issues in',
  admin: 'can administer',
};
const ALSO: Partial<Record<Role, string>> = {
  viewer: 'Read only: issues, scans and packages.',
  developer: 'Includes reading. Does not include ignoring issues.',
  member: 'Includes reading, starting scans, and creating, editing and deleting projects in this scope.',
  admin: 'Includes users, groups, access, tokens, single sign-on and environments.',
};

export function describeGrant(who: string, role: Role, scope: Scope) {
  return {
    text: role === 'admin' ? `${who} can do everything in this organisation.` : `${who} ${VERB[role]} ${describeScope(scope)}.`,
    also: ALSO[role],
  };
}

export const envLabel = (e: string) => e || 'No environment';
export const UNASSIGNED = '-';

/** Keeps the chosen environment when moving between the overview, projects and issues. */
export function withEnv(to: string, environment: string) {
  if (!environment) return to;
  return `${to}${to.includes('?') ? '&' : '?'}environment=${encodeURIComponent(environment)}`;
}

export const ENV_PATTERN = '[a-z0-9][a-z0-9\\-]{0,39}';
