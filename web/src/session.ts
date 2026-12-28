import { createContext, useContext } from 'react';
import { ROLES, type Role, type User } from './api';

export const SessionCtx = createContext<{ user: User; logout: () => void; reload: () => void } | null>(null);
export function useSession() {
  const s = useContext(SessionCtx);
  if (!s) throw new Error('useSession outside a session');
  return s;
}

/** Each role includes the ones before it. */
export const atLeast = (role: Role | undefined, needed: Role) => ROLES.indexOf(role ?? 'none') >= ROLES.indexOf(needed);

export const ROLE_LABEL: Record<Role, string> = { none: 'No role', viewer: 'Viewer', developer: 'Developer', member: 'Member', admin: 'Admin' };
export const ROLE_HELP: Record<Role, string> = {
  none: 'Sees only what a grant or a group gives.',
  viewer: 'Reads projects, issues, scans and packages.',
  developer: 'Also starts scans.',
  member: 'Also ignores and reopens issues, and creates, edits and deletes projects.',
  admin: 'Also manages users, groups, access, tokens, single sign-on, environments and feature flags, and reads the audit log.',
};
