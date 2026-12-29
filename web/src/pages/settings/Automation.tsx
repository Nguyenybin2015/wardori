import { useRef, useState } from 'react';
import {
  api,
  KINDS,
  SEVERITIES,
  useApi,
  type AutomationRule,
  type Environment,
  type Kind,
  type RuleAction,
  type RuleConditions,
  type RuleOnly,
  type RulePreview,
  type Severity,
  type TicketTarget,
} from '../../api';
import { Link } from '../../router';
import { useFlag } from '../../session';
import { RULE_ONLY, ruleText, TRACKER_LABELS } from '../../rules';
import { cap, Confirm, Dialog, Empty, ErrorBox, Field, Icon, kindLabel, Load, plural, Time, useSubmit } from '../../ui';

const TARGETS = Object.keys(TRACKER_LABELS) as TicketTarget[];

export function Automation() {
  const on = useFlag('automation');
  const rules = useApi<AutomationRule[]>(on ? '/automation/rules' : null);
  const [editing, setEditing] = useState<AutomationRule | 'new'>();
  const [removing, setRemoving] = useState<AutomationRule>();
  const [reopen, setReopen] = useState(false);
  const [toggleErr, setToggleErr] = useState<Error>();
  const [toggling, setToggling] = useState<number>();

  const toggle = async (r: AutomationRule) => {
    setToggling(r.id);
    setToggleErr(undefined);
    try {
      await api(`/automation/rules/${encodeURIComponent(r.id)}`, {
        method: 'PUT',
        body: { name: r.name, enabled: !r.enabled, action: r.action, conditions: r.conditions },
      });
      rules.reload();
    } catch (e) {
      setToggleErr(e instanceof Error ? e : new Error('Something went wrong.'));
    } finally {
      setToggling(undefined);
    }
  };

  if (!on) {
    return (
      <>
        <p className="intro">
          Rules run when a scan of the main branch arrives. They can temporarily ignore matching issues or queue tickets for new ones. They never ignore known exploited issues or leaked keys that still work, and CI exit codes do not use them.
        </p>
        <div className="notice">
          <Icon name="skip" />
          <p>
            Automation rules are turned off. Turn them on under <Link to="/settings/feature-flags">Feature flags</Link> to manage rules here.
          </p>
        </div>
      </>
    );
  }

  return (
    <>
      <div className="lead">
        <p>
          Rules run when a scan of the main branch arrives, in order of creation. They never ignore known exploited issues or leaked keys that still work, never ignore permanently, and only act on an issue once. CI exit codes do not use these rules.
        </p>
        <button className="btn primary" onClick={() => setEditing('new')}>
          Add a rule
        </button>
      </div>
      {toggleErr && <ErrorBox error={toggleErr} />}
      <Load of={rules} rows={4}>
        {(d) =>
          !d.length ? (
            <Empty title="No automation rules yet">
              <p>Add a rule to temporarily ignore known noise or queue tickets for new issues that need attention.</p>
            </Empty>
          ) : (
            <table className="list">
              <thead>
                <tr>
                  <th scope="col">Rule</th>
                  <th scope="col">Activity</th>
                  <th scope="col">
                    <span className="sr">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {d.map((r) => (
                  <tr key={r.id}>
                    <td className="main">
                      <b>{r.name}</b> {!r.enabled && <span className="tag">Disabled</span>}
                      <small>{ruleText(r)}</small>
                      {r.action.type === 'ignore' && <small className="muted">Reason: {r.action.reason}</small>}
                      {r.lastError && (
                        <small className="warn">
                          <Icon name="issues" />
                          <span>
                            {r.lastError}
                            {r.lastErrorAt && (
                              <>
                                {' '}
                                (<Time at={r.lastErrorAt} />)
                              </>
                            )}
                          </span>
                        </small>
                      )}
                    </td>
                    <td data-l="Activity">
                      {r.action.type === 'ignore' ? plural(r.ignoring, 'issue') + ' ignored' : plural(r.waiting, 'ticket') + ' waiting'}
                    </td>
                    <td className="act">
                      <button className="btn small" disabled={toggling === r.id} onClick={() => void toggle(r)}>
                        {r.enabled ? 'Turn off' : 'Turn on'}
                      </button>{' '}
                      <button className="btn small" aria-label={`Edit ${r.name}`} onClick={() => setEditing(r)}>
                        Edit
                      </button>{' '}
                      <button
                        className="btn small"
                        aria-label={`Delete ${r.name}`}
                        onClick={() => {
                          setReopen(false);
                          setRemoving(r);
                        }}
                      >
                        Delete
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )
        }
      </Load>
      {editing && (
        <RuleDialog
          rule={editing === 'new' ? null : editing}
          onClose={() => setEditing(undefined)}
          onDone={() => {
            setEditing(undefined);
            rules.reload();
          }}
        />
      )}
      {removing && (
        <Confirm
          title={`Delete rule ${removing.name}?`}
          action="Delete rule"
          onClose={() => setRemoving(undefined)}
          onConfirm={async () => {
            const qs = removing.action.type === 'ignore' && removing.ignoring > 0 && reopen ? '?reopen=true' : '';
            await api(`/automation/rules/${encodeURIComponent(removing.id)}${qs}`, { method: 'DELETE' });
            setRemoving(undefined);
            rules.reload();
          }}
        >
          <p>
            {removing.action.type === 'ticket'
              ? 'Tickets waiting in the queue for this rule are cancelled. Tickets already created stay.'
              : 'Future scans will no longer apply this rule.'}
          </p>
          {removing.action.type === 'ignore' && removing.ignoring > 0 && (
            <label className="radio">
              <input type="checkbox" checked={reopen} onChange={(e) => setReopen(e.target.checked)} />
              <span>Reopen the {removing.ignoring === 1 ? '1 issue' : `${removing.ignoring} issues`} it ignores</span>
            </label>
          )}
        </Confirm>
      )}
    </>
  );
}

function RuleDialog({ rule, onClose, onDone }: { rule: AutomationRule | null; onClose: () => void; onDone: () => void }) {
  const envs = useApi<Environment[] | null>('/environments');
  const [name, setName] = useState(rule?.name ?? '');
  const [enabled, setEnabled] = useState(rule?.enabled ?? true);
  const [actionType, setActionType] = useState<'ignore' | 'ticket'>(rule?.action.type ?? 'ignore');
  const [reason, setReason] = useState(rule?.action.type === 'ignore' ? rule.action.reason : '');
  const [days, setDays] = useState(rule?.action.type === 'ignore' ? String(rule.action.days) : '30');
  const [target, setTarget] = useState<TicketTarget>(rule?.action.type === 'ticket' ? rule.action.target : 'jira');
  const [severities, setSeverities] = useState<Severity[]>(rule?.conditions.severities ?? []);
  const [kinds, setKinds] = useState<Kind[]>(rule?.conditions.kinds ?? []);
  // Select encoding: "__any__" = null (all), "-" = "" (unassigned), else environment name.
  const [envPick, setEnvPick] = useState(rule?.conditions.environment == null ? '__any__' : rule.conditions.environment === '' ? '-' : rule.conditions.environment);
  const [project, setProject] = useState(rule?.conditions.project ?? '');
  const [pkg, setPkg] = useState(rule?.conditions.package ?? '');
  const [issue, setIssue] = useState(rule?.conditions.issue ?? '');
  const [only, setOnly] = useState<RuleOnly[]>(rule?.conditions.only ?? []);
  const [preview, setPreview] = useState<{ busy?: boolean; data?: RulePreview; error?: Error }>({});
  const previewSeq = useRef(0);

  const clearPreview = () => {
    previewSeq.current++;
    setPreview({});
  };

  const buildPayload = (): { action: RuleAction; conditions: RuleConditions } => {
    const parsedDays = Number(days);
    const action: RuleAction =
      actionType === 'ignore' ? { type: 'ignore', reason: reason.trim(), days: days === '' ? 0 : parsedDays } : { type: 'ticket', target };
    const conditions: RuleConditions = {
      ...(severities.length ? { severities } : {}),
      ...(kinds.length ? { kinds } : {}),
      environment: envPick === '__any__' ? null : envPick === '-' ? '' : envPick,
      ...(project.trim() ? { project: project.trim() } : {}),
      ...(pkg.trim() ? { package: pkg.trim() } : {}),
      ...(issue.trim() ? { issue: issue.trim() } : {}),
      ...(only.length ? { only } : {}),
    };
    return { action, conditions };
  };

  const toggleItem = <T extends string>(list: T[], v: T, set: (next: T[]) => void) => {
    clearPreview();
    set(list.includes(v) ? list.filter((x) => x !== v) : [...list, v]);
  };

  const toggleOnly = (k: RuleOnly) => {
    clearPreview();
    setOnly((cur) => {
      if (cur.includes(k)) return cur.filter((x) => x !== k);
      const conflict: Partial<Record<RuleOnly, RuleOnly>> = {
        fixable: 'noFix',
        noFix: 'fixable',
        imported: 'notImported',
        notImported: 'imported',
      };
      return [...cur.filter((x) => x !== conflict[k]), k];
    });
  };

  const runPreview = async () => {
    const seq = ++previewSeq.current;
    setPreview({ busy: true });
    try {
      const data = await api<RulePreview>('/automation/rules/preview', { method: 'POST', body: buildPayload() });
      if (seq === previewSeq.current) setPreview({ data });
    } catch (e) {
      if (seq === previewSeq.current) setPreview({ error: e instanceof Error ? e : new Error('Could not preview rule.') });
    }
  };

  const { busy, error, onSubmit } = useSubmit(async () => {
    const { action, conditions } = buildPayload();
    await api(rule ? `/automation/rules/${encodeURIComponent(rule.id)}` : '/automation/rules', {
      method: rule ? 'PUT' : 'POST',
      body: { name: name.trim(), enabled, action, conditions },
    });
    onDone();
  });

  const payload = buildPayload();
  const envNames = (envs.data ?? []).map((e) => e.name);

  return (
    <Dialog title={rule ? `Edit ${rule.name}` : 'Add an automation rule'} onClose={onClose} wide>
      <form onSubmit={onSubmit}>
        <div className="pair">
          <Field label="Name">
            {(id) => <input id={id} required maxLength={80} value={name} onChange={(e) => setName(e.target.value)} autoComplete="off" />}
          </Field>
          <Field label="Status">
            {(id) => (
              <label className="radio" htmlFor={id}>
                <input id={id} type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
                <span>Enabled</span>
              </label>
            )}
          </Field>
        </div>

        <fieldset>
          <legend>Action</legend>
          <div className="seg" role="group" aria-label="Action type">
            <button
              type="button"
              aria-pressed={actionType === 'ignore'}
              onClick={() => {
                setActionType('ignore');
                setOnly((cur) => cur.filter((x) => x !== 'kev'));
                clearPreview();
              }}
            >
              Ignore temporarily
            </button>
            <button
              type="button"
              aria-pressed={actionType === 'ticket'}
              onClick={() => {
                setActionType('ticket');
                clearPreview();
              }}
            >
              Create a ticket
            </button>
          </div>
          {actionType === 'ignore' ? (
            <div className="pair">
              <Field label="Reason (required)">
                {(id) => <input id={id} required maxLength={500} value={reason} onChange={(e) => setReason(e.target.value)} placeholder="Accepted for internal tooling" />}
              </Field>
              <Field label="Days (1 to 365)">
                {(id) => <input id={id} type="number" required min={1} max={365} step={1} value={days} onChange={(e) => setDays(e.target.value)} />}
              </Field>
            </div>
          ) : (
            <Field label="Tracker">
              {(id) => (
                <select id={id} value={target} onChange={(e) => setTarget(e.target.value as TicketTarget)}>
                  {TARGETS.map((t) => (
                    <option key={t} value={t}>
                      {TRACKER_LABELS[t]}
                    </option>
                  ))}
                </select>
              )}
            </Field>
          )}
        </fieldset>

        <fieldset>
          <legend>Conditions (at least one)</legend>
          <div>
            <span className="label">Severity</span>
            <div className="chips">
              {SEVERITIES.map((s) => (
                <button key={s} type="button" className="chip" aria-pressed={severities.includes(s)} onClick={() => toggleItem(severities, s, setSeverities)}>
                  {cap(s)}
                </button>
              ))}
            </div>
          </div>
          <div>
            <span className="label">Type</span>
            <div className="chips">
              {KINDS.map((k) => (
                <button key={k} type="button" className="chip" aria-pressed={kinds.includes(k)} onClick={() => toggleItem(kinds, k, setKinds)}>
                  {kindLabel(k)}
                </button>
              ))}
            </div>
          </div>
          <div className="pair">
            <Field label="Environment">
              {(id) => (
                <select
                  id={id}
                  value={envPick}
                  onChange={(e) => {
                    clearPreview();
                    setEnvPick(e.target.value);
                  }}
                >
                  <option value="__any__">Any environment</option>
                  <option value="-">Unassigned</option>
                  {envNames.map((e) => (
                    <option key={e} value={e}>
                      {e}
                    </option>
                  ))}
                  {envPick !== '__any__' && envPick !== '-' && !envNames.includes(envPick) && <option value={envPick}>{envPick}</option>}
                </select>
              )}
            </Field>
            <Field label="Project (exact or prefix*)" hint="Case sensitive.">
              {(id, h) => (
                <input
                  id={id}
                  maxLength={200}
                  value={project}
                  placeholder="shop-*"
                  aria-describedby={h}
                  onChange={(e) => {
                    clearPreview();
                    setProject(e.target.value);
                  }}
                />
              )}
            </Field>
          </div>
          <div className="pair">
            <Field label="Package (exact or prefix*)" hint="Not case sensitive.">
              {(id, h) => (
                <input
                  id={id}
                  maxLength={200}
                  value={pkg}
                  placeholder="lodash"
                  aria-describedby={h}
                  onChange={(e) => {
                    clearPreview();
                    setPkg(e.target.value);
                  }}
                />
              )}
            </Field>
            <Field label="Issue or alias (exact or prefix*)" hint="Matches rule ID and aliases.">
              {(id, h) => (
                <input
                  id={id}
                  maxLength={200}
                  value={issue}
                  placeholder="CVE-2024-*"
                  aria-describedby={h}
                  onChange={(e) => {
                    clearPreview();
                    setIssue(e.target.value);
                  }}
                />
              )}
            </Field>
          </div>
          <div>
            <span className="label">Only when (all selected must match)</span>
            <div className="checks">
              {RULE_ONLY.map((o) => {
                const blocked = o.key === 'kev' && actionType === 'ignore';
                return (
                  <label key={o.key} className="radio">
                    <input type="checkbox" checked={only.includes(o.key)} disabled={blocked} onChange={() => toggleOnly(o.key)} />
                    <span>
                      {o.label}
                      <small>{o.help}</small>
                    </span>
                  </label>
                );
              })}
            </div>
          </div>
        </fieldset>

        <div className="preview">
          <p>{ruleText(payload)}</p>
          <div className="row">
            <button type="button" className="btn small" disabled={preview.busy} onClick={() => void runPreview()}>
              {preview.busy ? 'Checking…' : 'Preview matches'}
            </button>
          </div>
          {preview.error && <ErrorBox error={preview.error} />}
          {preview.data && (
            <div>
              <p>
                <b>{plural(preview.data.matches, 'open issue')}</b> {preview.data.matches === 1 ? 'matches' : 'match'} this rule.
              </p>
              {preview.data.examples.length > 0 && (
                <ul>
                  {preview.data.examples.map((ex) => (
                    <li key={ex.id}>
                      <span className="mono">{ex.projectName}</span>: {ex.title}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}
        </div>

        {error && <ErrorBox error={error} />}
        <footer>
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button className="btn primary" disabled={busy}>
            {busy ? 'Saving…' : rule ? 'Save rule' : 'Create rule'}
          </button>
        </footer>
      </form>
    </Dialog>
  );
}
