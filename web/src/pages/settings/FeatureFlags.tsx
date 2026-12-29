import { useState, type FormEvent } from 'react';
import { api, useApi, type Features, type FeatureSettings, type Flag, type SlaDays, type SsoConfig } from '../../api';
import { Link } from '../../router';
import { useSession } from '../../session';
import { ErrorBox, Field, Icon, Load, useSubmit } from '../../ui';

export function FeatureFlags() {
  const settings = useApi<FeatureSettings>('/features');
  const sla = useApi<SlaDays>('/sla');
  const stale = useApi<{ days: number }>('/stale-projects');
  const report = useApi<Schedule>('/report-schedule');
  return (
    <>
      <p className="intro">A feature flag turns a feature on or off for everyone in your organisation. A change works at once, and turning a feature off deletes no issues.</p>
      <Load of={settings} rows={3}>
        {(f) => <SwitchList f={f} onSaved={settings.setData} />}
      </Load>
      <Load of={sla} rows={4}>
        {(d) => <DaysForm d={d} on={settings.data?.sla ?? false} />}
      </Load>
      <Load of={stale} rows={2}>
        {(d) => <StaleForm days={d.days} on={settings.data?.staleProjects ?? false} />}
      </Load>
      <Load of={report} rows={2}>
        {(d) => <ReportForm d={d} on={settings.data?.weeklyReport ?? false} slack={settings.data?.slackConfigured ?? false} />}
      </Load>
      <SsoState />
    </>
  );
}

const GROUPS: { title: string; flags: [Flag, string, string][] }[] = [
  {
    title: 'When scans run',
    flags: [
      ['manualScan', 'Start scans by hand', 'The “Scan now” button of a project.'],
      ['scheduledScan', 'Daily scans', 'Scans every project with a repository once a day.'],
      ['webhookScan', 'Scans on push from GitHub', 'Scans a project when GitHub reports a push to its branch.'],
      ['reportUpload', 'Reports from CI', 'Accepts reports of “wardori scan --push”. While this is off, CI jobs that push a report fail.'],
    ],
  },
  {
    title: 'What scans on the server look for',
    flags: [
      ['scanDependencies', 'Dependencies', 'Known vulnerabilities in open source packages.'],
      ['scanCode', 'Code', 'Dangerous code, such as SQL injection.'],
      ['scanSecrets', 'Secrets', 'Passwords and keys in the repository. While this is off, they are still hidden in code excerpts.'],
      ['scanSecretHistory', 'Secrets in git history', 'Also looks for secrets that were removed from the code but are still in earlier commits. Needs “Secrets” to be on. Scans take longer, because the whole history is downloaded.'],
      ['checkKeys', 'Check leaked keys', 'Asks GitHub, GitLab, Slack, Stripe and other services whether the keys that a scan finds still work. This sends each key to the service that issued it, and can show up in its log. Needs “Secrets” to be on.'],
      ['scanConfig', 'Infrastructure', 'Insecure settings in Terraform, Kubernetes, Docker and similar files.'],
      ['scanLicenses', 'Licences', 'Packages with a licence that your policy does not allow.'],
    ],
  },
  {
    title: 'Working with issues',
    flags: [
      ['ignoreIssues', 'Ignore issues in the dashboard', 'While this is off, a .wardori.yml file in a repository can still ignore issues, and ignored issues can be reopened.'],
      ['riskOwner', 'Owner of ignored issues', 'Names who answers for ignoring an issue, and lists ignored issues that open again soon or never.'],
      ['export', 'Export to CSV and HTML', 'Saves the list of issues, with its filters, or a summary from the overview as a file. Neither has code or secrets.'],
      ['aiExport', 'Copy for AI', 'Copies open issues as text for a coding assistant.'],
      ['packages', 'Package list', 'The packages and licences of each project.'],
      ['trends', 'Trends and time to fix', 'The 30-day chart and the average time to fix on the overview.'],
      ['tickets', 'Tickets', 'Creates a ticket in Jira, GitHub, GitLab or Redmine, or sends it to a webhook, from an issue. Set them up under Settings, Tickets.'],
      ['automation', 'Automation rules', 'Rules that temporarily ignore matching issues or queue tickets for new ones, after a scan of the main branch. Known exploited issues and working keys are never ignored.'],
      ['aiTriage', 'AI triage', 'Members can ask Claude whether an issue is likely a real problem. This sends its details and code to Anthropic, with your own API key. Set it up under Settings, AI triage.'],
      ['upgrades', 'Upgrades', 'Lists which dependency upgrades fix the most issues.'],
      ['staleProjects', 'Projects not scanned lately', 'Marks projects without a complete scan for a number of days, which you set below, and counts them on the overview.'],
      ['sla', 'Fix deadlines', 'Shows when each open issue must be fixed, and a filter for overdue issues.'],
    ],
  },
  {
    title: 'Slack',
    flags: [
      ['slackNew', 'Message about new issues', 'Sent after a scan that finds new critical or high issues, with numbers and a link only.'],
      ['slaSlack', 'Message about overdue issues', 'At most one a day, with numbers and a link only.'],
      ['weeklyReport', 'Weekly report', 'Once a week, how many issues are open, new and fixed, with numbers and a link only. You set the day and the hour below.'],
    ],
  },
];

function SwitchList({ f, onSaved }: { f: FeatureSettings; onSaved: (f: FeatureSettings) => void }) {
  const { reload } = useSession();
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState<{ group: string; error: Error }>();
  const change = async (group: string, body: Partial<Features>) => {
    setBusy(true);
    setFailed(undefined);
    try {
      onSaved(await api<FeatureSettings>('/features', { method: 'PATCH', body }));
      reload(); // the other pages read the flags from the session
    } catch (e) {
      setFailed({ group, error: e instanceof Error ? e : new Error('Something went wrong.') });
    } finally {
      setBusy(false);
    }
  };
  const slackMissing = !f.slackConfigured && 'Nothing is sent until WARDORI_SLACK_WEBHOOK is set on the server.';
  const missing: Partial<Record<Flag, string | false>> = { slackNew: slackMissing, slaSlack: slackMissing || (!f.sla && 'Turn on fix deadlines first.'), weeklyReport: slackMissing };
  return (
    <>
      {GROUPS.map(({ title, flags }) => (
        <section key={title} className="card">
          <h3>{title}</h3>
          {flags.map(([flag, label, help]) => (
            <label key={flag} className="radio">
              <input
                type="checkbox"
                checked={f[flag]}
                disabled={busy || ((flag === 'slaSlack' || flag === 'weeklyReport') && Boolean(missing[flag]) && !f[flag])}
                onChange={(e) => void change(title, { [flag]: e.target.checked })}
              />
              <span>
                {label}
                <small>
                  {help} {missing[flag]}
                </small>
              </span>
            </label>
          ))}
          {failed?.group === title && <ErrorBox error={failed.error} />}
        </section>
      ))}
    </>
  );
}

function SsoState() {
  const sso = useApi<SsoConfig>('/sso');
  return (
    <section className="card">
      <h3>Single sign-on</h3>
      <p className="muted">
        {sso.data && (sso.data.enabled ? 'On. ' : 'Off. ')}
        It has its own switch, next to its settings. <Link to="/settings/sso">Open single sign-on</Link>
      </p>
    </section>
  );
}

const LEVELS = [
  ['critical', 'Critical'],
  ['high', 'High'],
  ['medium', 'Medium'],
  ['low', 'Low'],
] as const;

function DaysForm({ d, on }: { d: SlaDays; on: boolean }) {
  const [saved, setSaved] = useState(false);
  const { busy, error, onSubmit } = useSubmit(async (f) => {
    setSaved(false);
    const body = Object.fromEntries(LEVELS.map(([k]) => [k, f.get(k) ? Number(f.get(k)) : null]));
    await api<SlaDays>('/sla', { method: 'PUT', body });
    setSaved(true);
  });
  return (
    <form className="card" onSubmit={onSubmit} onChange={() => setSaved(false)}>
      <h3>Days to fix an issue</h3>
      <p className="muted">
        Counted from the day an issue was first seen, or came back after a fix. Ignoring and reopening an issue does not give more time. Empty means no deadline.
        {!on && ' These numbers are used once fix deadlines are on.'}
      </p>
      <div className="pair">
        {LEVELS.map(([k, label]) => (
          <Field key={k} label={label}>
            {(id) => <input id={id} name={k} type="number" min={1} max={3650} step={1} defaultValue={d[k] ?? ''} />}
          </Field>
        ))}
      </div>
      {error && <ErrorBox error={error} />}
      <div role="status" className={saved ? 'state ok' : undefined}>
        {saved && (
          <>
            <Icon name="ok" />
            Saved.
          </>
        )}
      </div>
      <div className="row">
        <button className="btn primary" disabled={busy}>
          Save
        </button>
      </div>
    </form>
  );
}

function StaleForm({ days, on }: { days: number; on: boolean }) {
  const [saved, setSaved] = useState(false);
  const { busy, error, onSubmit } = useSubmit(async (f) => {
    setSaved(false);
    await api('/stale-projects', { method: 'PUT', body: { days: Number(f.get('days')) } });
    setSaved(true);
  });
  return (
    <form className="card" onSubmit={onSubmit} onChange={() => setSaved(false)}>
      <h3>Days without a scan</h3>
      <p className="muted">
        A project without a complete scan for this long is marked. A new project has this long for its first scan.
        {!on && ' The number is used once “Projects not scanned lately” is on.'}
      </p>
      <div className="pair">
        <Field label="Days">{(id) => <input id={id} name="days" type="number" min={1} max={365} step={1} required defaultValue={days} />}</Field>
      </div>
      {error && <ErrorBox error={error} />}
      <div role="status" className={saved ? 'state ok' : undefined}>
        {saved && (
          <>
            <Icon name="ok" />
            Saved.
          </>
        )}
      </div>
      <div className="row">
        <button className="btn primary" disabled={busy}>
          Save
        </button>
      </div>
    </form>
  );
}

interface Schedule {
  day: number;
  hour: number;
}
const DAYS = ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday'];

function ReportForm({ d, on, slack }: { d: Schedule; on: boolean; slack: boolean }) {
  const [state, setState] = useState<{ busy?: boolean; done?: string; error?: Error }>({});
  const { busy, done, error } = state;
  const run = async (what: () => Promise<unknown>, done: string) => {
    setState({ busy: true });
    try {
      await what();
      setState({ done });
    } catch (e) {
      setState({ error: e instanceof Error ? e : new Error('Something went wrong.') });
    }
  };
  const save = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const f = new FormData(e.currentTarget);
    void run(() => api('/report-schedule', { method: 'PUT', body: { day: Number(f.get('day')), hour: Number(f.get('hour')) } }), 'Saved.');
  };
  return (
    <form className="card" onSubmit={save} onChange={() => setState((s) => ({ ...s, done: undefined }))}>
      <h3>When the weekly report is sent</h3>
      <p className="muted">
        The hour is in UTC. After a change, the first report comes at the next chosen time.
        {!on && ' This is used once “Weekly report” is on.'}
      </p>
      <div className="pair">
        <Field label="Day">
          {(id) => (
            <select id={id} name="day" defaultValue={d.day}>
              {DAYS.map((name, i) => (
                <option key={name} value={i + 1}>
                  {name}
                </option>
              ))}
            </select>
          )}
        </Field>
        <Field label="Hour (UTC)">{(id) => <input id={id} name="hour" type="number" min={0} max={23} step={1} required defaultValue={d.hour} />}</Field>
      </div>
      {error && <ErrorBox error={error} />}
      <div role="status" className={done ? 'state ok' : undefined}>
        {done && (
          <>
            <Icon name="ok" />
            {done}
          </>
        )}
      </div>
      <div className="row">
        <button className="btn primary" disabled={busy}>
          Save
        </button>
        {on && slack && (
          <button type="button" className="btn" disabled={busy} onClick={() => void run(() => api('/report-schedule/test', { method: 'POST' }), 'Sent to Slack.')}>
            Send one now
          </button>
        )}
      </div>
    </form>
  );
}
