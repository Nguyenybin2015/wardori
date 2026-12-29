import type { AutomationRule, Kind, RuleOnly, TicketTarget } from './api';

export const TRACKER_LABELS: Record<TicketTarget, string> = {
  jira: 'Jira',
  github: 'GitHub',
  gitlab: 'GitLab',
  redmine: 'Redmine',
  webhook: 'webhook',
};

const KIND_TEXT: Record<Kind, string> = {
  sca: 'dependency',
  code: 'code',
  container: 'container image',
  iac: 'infrastructure',
  secret: 'secret',
  license: 'licence',
};

export const RULE_ONLY: { key: RuleOnly; label: string; text: string; help: string }[] = [
  { key: 'kev', label: 'Known exploited', text: 'known exploited', help: 'Listed in CISA KEV. Not allowed for ignore rules.' },
  { key: 'fixable', label: 'Fix available', text: 'fix available', help: 'Dependency or image with a fixed version.' },
  { key: 'noFix', label: 'No fix', text: 'no fix', help: 'Dependency or image without a fixed version.' },
  { key: 'dev', label: 'Development only', text: 'development only', help: 'Marked as a development dependency.' },
  { key: 'test', label: 'Test code', text: 'test code', help: 'Code or infrastructure finding in tests.' },
  { key: 'imported', label: 'Imported', text: 'imported', help: 'Reachability is imported or called.' },
  { key: 'notImported', label: 'Not imported', text: 'not imported', help: 'Reachability is not imported or not called.' },
  { key: 'lowEpss', label: 'Low EPSS', text: 'low EPSS', help: 'EPSS score above 0 and below 1%.' },
];

const ONLY_TEXT = Object.fromEntries(RULE_ONLY.map((o) => [o.key, o.text])) as Record<RuleOnly, string>;

const joinList = (items: string[], word: 'or' | 'and') =>
  items.length <= 1 ? (items[0] ?? '') : items.length === 2 ? `${items[0]} ${word} ${items[1]}` : `${items.slice(0, -1).join(', ')} ${word} ${items[items.length - 1]}`;

/** Human-readable description of an automation rule. */
export function ruleText(rule: Pick<AutomationRule, 'action' | 'conditions'>): string {
  const { action, conditions: c } = rule;
  const head =
    action.type === 'ignore'
      ? `Ignore for ${action.days} ${action.days === 1 ? 'day' : 'days'}`
      : action.target === 'webhook'
        ? 'Send a ticket to the webhook'
        : `Create a ticket in ${TRACKER_LABELS[action.target] ?? action.target}`;
  const parts: string[] = [];
  if (c.severities?.length) parts.push(joinList(c.severities, 'or'));
  if (c.kinds?.length) parts.push(joinList(c.kinds.map((k) => KIND_TEXT[k] ?? k), 'or'));
  if (c.environment === '') parts.push('without environment');
  else if (c.environment != null) parts.push(`in ${c.environment}`);
  if (c.project) parts.push(`in ${c.project.endsWith('*') ? 'projects' : 'project'} ${c.project}`);
  if (c.package) parts.push(`for ${c.package.endsWith('*') ? 'packages' : 'package'} ${c.package}`);
  if (c.issue) parts.push(`for ${c.issue.endsWith('*') ? 'issues' : 'issue'} ${c.issue}`);
  if (c.only?.length) parts.push(`only when ${joinList(c.only.map((o) => ONLY_TEXT[o] ?? o), 'and')}`);
  return parts.length ? `${head}: ${parts.join(', ')}` : head;
}
