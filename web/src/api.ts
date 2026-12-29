import { useCallback, useEffect, useRef, useState } from 'react';

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'unknown'] as const;
export type Severity = (typeof SEVERITIES)[number];
export const KINDS = ['sca', 'code', 'container', 'iac', 'secret', 'license'] as const;
export type Kind = (typeof KINDS)[number];
export const REACHES = ['called', 'imported', 'unknown', 'not_imported', 'not_called'] as const;
export type Reach = (typeof REACHES)[number];
export type Status = 'open' | 'fixed' | 'ignored';
export const ROLES = ['none', 'viewer', 'developer', 'member', 'admin'] as const;
export type Role = (typeof ROLES)[number];
export type Id = number | string;
export type Counts = Partial<Record<Severity, number>>;

/** What the organisation switched on. */
export type Flag =
  | 'sla'
  | 'slaSlack'
  | 'manualScan'
  | 'scheduledScan'
  | 'webhookScan'
  | 'reportUpload'
  | 'scanDependencies'
  | 'scanCode'
  | 'scanSecrets'
  | 'scanSecretHistory'
  | 'checkKeys'
  | 'scanConfig'
  | 'scanLicenses'
  | 'ignoreIssues'
  | 'aiExport'
  | 'packages'
  | 'trends'
  | 'slackNew'
  | 'riskOwner'
  | 'export'
  | 'tickets'
  | 'staleProjects'
  | 'upgrades'
  | 'weeklyReport'
  | 'automation'
  | 'aiTriage';
export type Features = Record<Flag, boolean>;
export interface FeatureSettings extends Features {
  slackConfigured: boolean;
}
/** Days to fix an issue; null = no deadline. */
export type SlaDays = Record<'critical' | 'high' | 'medium' | 'low', number | null>;

export interface User {
  id: Id;
  email: string;
  /** Role on every project of the organisation; "none" when access comes from grants alone. */
  role: Role;
  org?: string;
  canCreateProjects?: boolean;
  hasPassword?: boolean;
  features?: Features;
  sso?: boolean;
}
export interface Project {
  id: Id;
  name: string;
  /** "" = not assigned to an environment. */
  environment: string;
  /** The caller's effective role on this project. */
  role: Role;
  targetType: string;
  repoUrl?: string;
  branch?: string;
  lastScanAt: string | null;
  /** Not scanned for longer than the organisation allows. */
  stale?: boolean;
  lastScanStatus?: string;
  lastScanPartial?: boolean;
  lastScanNotes?: string[];
  open?: Counts;
  score: number;
  /** Whether issues may be opened in the repository; "" when this server cannot. */
  githubIssues?: '' | 'unconfirmed' | 'confirmed';
}
export interface TrendPoint {
  date: string;
  critical: number;
  high: number;
  medium: number;
  low: number;
}
export interface Overview {
  projects: number;
  staleProjects: number;
  open: Counts;
  byKind: Partial<Record<Kind, number>>;
  kev: number;
  fixable: number;
  fixedLast30d: number;
  mttrDays: number | null;
  trend: TrendPoint[] | null;
  topProjects: Project[] | null;
}
export interface Package {
  name: string;
  version: string;
  ecosystem: string;
  fixedVersion?: string;
  direct: boolean;
  dev: boolean;
  licenses?: string[];
  path?: string[];
  file?: string;
}
/** One change of a dependency, and the open issues that it ends. */
export interface Upgrade {
  projectId: Id;
  projectName: string;
  environment: string;
  kind: Kind;
  ecosystem: string;
  name: string;
  version: string;
  file: string;
  direct: boolean;
  /** "" when no single version is known to fix all issues. */
  fixedVersion: string;
  major: boolean;
  counts: Counts;
  issues: number;
  score: number;
  kev: boolean;
  path?: string[];
  findings: { id: Id; ruleId: string; severity: Severity; title: string }[];
}
export interface UpgradeList {
  items: Upgrade[];
  total: number;
  issues: number;
  /** Open issues in packages for which no fix exists. */
  unfixable: number;
}
export interface Issue {
  id: Id;
  projectId: Id;
  projectName: string;
  environment: string;
  canTriage: boolean;
  status: Status;
  firstSeen: string;
  lastSeen: string;
  fixedAt: string | null;
  ignoreUntil: string | null;
  ignoredBy: '' | 'user' | 'policy' | 'rule';
  /** Who answers for ignoring it; null without one, or while the feature is off. */
  owner: { id: number; email: string; hasAccess: boolean } | null;
  /** Null without one, or while the feature is off. */
  ticket: Ticket | null;
  dueAt: string | null;
  overdue: boolean;
  kind: Kind;
  ruleId: string;
  aliases?: string[];
  title: string;
  description?: string;
  remediation?: string;
  severity: Severity;
  cvss?: number;
  epss?: number;
  kev?: boolean;
  cwe?: string[];
  references?: string[];
  package?: Package;
  location: { file: string; startLine?: number; endLine?: number; snippet?: string; resource?: string; commit?: string };
  sources: string[] | null;
  reachability?: Reach;
  /** What the code uses of an imported package; without a name it is an import. */
  uses?: { name?: string; file: string; line: number; inAdvisory?: boolean }[];
  /** What the issuer of a leaked key said. */
  keyCheck?: { status: 'active' | 'refused'; host: string; at: string };
  score: number;
  ignoreReason?: string;
}
export type TicketTarget = 'jira' | 'github' | 'gitlab' | 'redmine' | 'webhook';
export interface Ticket {
  target: TicketTarget;
  /** "unknown": nobody can tell whether it exists. */
  status: 'creating' | 'done' | 'unknown';
  url: string;
  createdBy: string;
  createdAt: string;
  /** What its link must start with, while one can be added. */
  linkBase?: string;
}
export type RuleOnly = 'kev' | 'fixable' | 'noFix' | 'dev' | 'test' | 'imported' | 'notImported' | 'lowEpss';
export type RuleAction =
  | { type: 'ignore'; reason: string; days: number }
  | { type: 'ticket'; target: TicketTarget };
export interface RuleConditions {
  severities?: Severity[];
  kinds?: Kind[];
  environment: string | null;
  project?: string;
  package?: string;
  issue?: string;
  only?: RuleOnly[];
}
export interface AutomationRule {
  id: number;
  name: string;
  enabled: boolean;
  action: RuleAction;
  conditions: RuleConditions;
  createdAt: string;
  createdBy: string;
  ignoring: number;
  waiting: number;
  lastError: string;
  lastErrorAt: string | null;
}
export interface RulePreview {
  matches: number;
  examples: { id: number; title: string; projectName: string }[];
}
export interface JiraConfig {
  configured: boolean;
  /** The server has the key that encrypts the token. */
  available: boolean;
  tokenSet: boolean;
  site: string;
  email: string;
  projectKey: string;
  issueType: string;
}
/** The settings of a tracker other than Jira Cloud. */
export interface TrackerConfig {
  configured: boolean;
  available: boolean;
  tokenSet: boolean;
  site: string;
  project: string;
}
export interface AIConfig {
  configured: boolean;
  /** The server has the key that encrypts the API key. */
  available: boolean;
  keySet: boolean;
  model: string;
  models: string[];
  dailyLimit: number;
  usedToday: number;
}
export type Verdict = 'likely_real' | 'likely_not_a_problem' | 'unclear';
export interface IssueDetail extends Issue {
  /** What AI said about the issue. */
  suggestion: { verdict: Verdict; reason: string; checks: string[]; model: string; createdBy: string; createdAt: string; outdated: boolean } | null;
  /** The caller can ask AI about it now. */
  canSuggest: boolean;
  /** Where the caller can create a ticket now. */
  ticketTargets: TicketTarget[];
  history: { at: string; actor: string; action: string; note?: string }[] | null;
}
export interface ScannerRun {
  name: string;
  version?: string;
  kinds: Kind[] | null;
  status: 'ok' | 'error' | 'skipped';
  error?: string;
  durationMs: number;
}
export interface Scan {
  id: Id;
  status: 'queued' | 'running' | 'done' | 'failed';
  trigger: string;
  branch?: string;
  commit?: string;
  error?: string;
  createdAt: string;
  finishedAt: string | null;
  counts?: Counts;
  scanners?: ScannerRun[] | null;
  notes?: string[] | null;
}
export interface Token {
  id: Id;
  name: string;
  prefix: string;
  createdAt: string;
  lastUsedAt: string | null;
  project: string | null;
  environment: string | null;
  expiresAt: string | null;
}
export interface Environment {
  name: string;
  projects: number;
}
export interface Group {
  id: Id;
  name: string;
  externalName: string | null;
  members: { id: Id; email: string; via: 'manual' | 'sso' }[] | null;
}
export interface Grant {
  id: Id;
  subjectType: 'user' | 'group';
  subjectId: Id;
  subjectName: string;
  role: Role;
  /** Exact name, or a prefix that ends in *; null = all. */
  project: string | null;
  environment: string | null;
  createdAt: string;
  createdBy: string;
}
export interface Access {
  orgRole: Role;
  projects: { id: Id; name: string; environment: string; role: Role; via: string[] | null }[] | null;
}
export interface SsoConfig {
  configured: boolean;
  /** WARDORI_SECRET_KEY is set on the server. */
  available: boolean;
  enabled: boolean;
  issuer: string;
  clientId: string;
  secretSet: boolean;
  label: string;
  allowedDomains: string[] | null;
  groupsClaim: string;
  defaultRole: Role;
  requireSso: boolean;
  redirectUrl: string;
}
export interface AuthConfig {
  sso?: { enabled: boolean; org: string | null; label: string | null };
}
export interface AuditEntry {
  at: string;
  actor: string;
  action: string;
  target?: string;
  detail?: string;
}
export interface Page<T> {
  total: number;
  items: T[] | null;
}

export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

let onUnauthorized = () => {};
/** The server's answer when an administrator turned the feature off after the page was loaded. */
const FEATURE_OFF = 'this feature is turned off';
let onForbidden = () => {};
export const setAuthHandlers = (unauthorized: () => void, forbidden: () => void) => {
  onUnauthorized = unauthorized;
  onForbidden = forbidden;
};

/** 404 is included: a project the caller may no longer see looks as if it did not exist. */
export const isAccessError = (e: unknown) => e instanceof ApiError && (e.status === 403 || e.status === 404);

/** Runs a change. When access was revoked meanwhile, refreshes the page's data and says so. */
export async function guard(refresh: () => void, fn: () => Promise<void>) {
  try {
    await fn();
  } catch (e) {
    if (!isAccessError(e)) throw e;
    refresh();
    throw new ApiError((e as ApiError).status, 'You cannot do this any more. Your access was changed, or the item was removed.');
  }
}

export async function api<T>(path: string, init: { method?: string; body?: unknown; signal?: AbortSignal } = {}): Promise<T> {
  const method = init.method ?? 'GET';
  const headers: Record<string, string> = { Accept: 'application/json' };
  if (method !== 'GET') headers['X-Wardori'] = '1';
  if (init.body !== undefined) headers['Content-Type'] = 'application/json';
  let res: Response;
  try {
    res = await fetch(`/api${path}`, {
      method,
      headers,
      credentials: 'same-origin',
      body: init.body === undefined ? undefined : JSON.stringify(init.body),
      signal: init.signal,
    });
  } catch (e) {
    if (init.signal?.aborted) throw e;
    throw new ApiError(0, 'Cannot reach the Wardori server. Check your connection and that the server is running.');
  }
  const text = await res.text();
  let data: unknown;
  try {
    data = text ? JSON.parse(text) : undefined;
  } catch {
    throw new ApiError(res.status, `The server sent a reply that is not JSON (HTTP ${res.status}).`);
  }
  if (!res.ok) {
    if (res.status === 401 && path !== '/login') onUnauthorized();
    const message = (data as { error?: unknown } | undefined)?.error;
    if (res.status === 403 || message === FEATURE_OFF) onForbidden();
    throw new ApiError(res.status, typeof message === 'string' && message ? message : `Request failed (HTTP ${res.status}).`);
  }
  return data as T;
}

async function raw(path: string, accept: string, signal?: AbortSignal): Promise<Response> {
  let res: Response;
  try {
    res = await fetch(`/api${path}`, {
      method: 'GET',
      headers: { Accept: accept },
      credentials: 'same-origin',
      signal,
    });
  } catch (e) {
    if (signal?.aborted) throw e;
    throw new ApiError(0, 'Cannot reach the Wardori server. Check your connection and that the server is running.');
  }
  if (!res.ok) {
    const text = await res.text();
    if (res.status === 401) onUnauthorized();
    let message = `Request failed (HTTP ${res.status}).`;
    try {
      const data = text ? JSON.parse(text) as { error?: unknown } : undefined;
      if (typeof data?.error === 'string' && data.error) message = data.error;
    } catch {
      if (text.trim()) message = text.trim();
    }
    if (res.status === 403 || message === FEATURE_OFF) onForbidden();
    throw new ApiError(res.status, message);
  }
  return res;
}

export const apiText = async (path: string, signal?: AbortSignal) => (await raw(path, 'text/markdown', signal)).text();

/** Saves an answer as a file. A plain link would show an error of the server as a page. */
export async function download(path: string) {
  const res = await raw(path, '*/*');
  const a = document.createElement('a');
  a.href = URL.createObjectURL(await res.blob());
  a.download = /filename="([^"]+)"/.exec(res.headers.get('Content-Disposition') ?? '')?.[1] ?? 'wardori-issues';
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 60_000);
}

/** Loads `path`; keeps the previous data on screen while a new path or a reload is in flight. */
export function useApi<T>(path: string | null) {
  const [state, setState] = useState<{ data?: T; error?: ApiError | Error; loading: boolean }>({ loading: path !== null });
  const [tick, setTick] = useState(0);
  const first = useRef(true);
  useEffect(() => {
    if (path === null) return;
    const ctl = new AbortController();
    if (!first.current) setState((s) => ({ ...s, loading: true }));
    first.current = false;
    api<T>(path, { signal: ctl.signal }).then(
      (data) => !ctl.signal.aborted && setState({ data, loading: false }),
      (error: Error) => !ctl.signal.aborted && setState((s) => ({ data: isAccessError(error) ? undefined : s.data, error, loading: false })),
    );
    return () => ctl.abort();
  }, [path, tick]);
  const reload = useCallback(() => setTick((t) => t + 1), []);
  const setData = useCallback((data: T) => setState({ data, loading: false }), []);
  return { ...state, reload, setData };
}
