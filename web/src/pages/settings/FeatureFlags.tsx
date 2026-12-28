import { useState } from 'react';
import { api, useApi, type Features as Switches, type FeatureSettings, type SlaDays } from '../../api';
import { useSession } from '../../session';
import { ErrorBox, Field, Icon, Load, useSubmit } from '../../ui';

export function FeatureFlags() {
  const settings = useApi<FeatureSettings>('/features');
  const sla = useApi<SlaDays>('/sla');
  return (
    <>
      <p className="intro">A feature flag turns a feature on or off for everyone in your organisation. A change works at once, and turning a feature off deletes nothing.</p>
      <Load of={settings} rows={3}>
        {(f) => <SwitchList f={f} onSaved={settings.setData} />}
      </Load>
      <Load of={sla} rows={4}>
        {(d) => <DaysForm d={d} on={settings.data?.sla ?? false} />}
      </Load>
    </>
  );
}

function SwitchList({ f, onSaved }: { f: FeatureSettings; onSaved: (f: FeatureSettings) => void }) {
  const { reload } = useSession();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<Error>();
  const change = async (body: Partial<Switches>) => {
    setBusy(true);
    setError(undefined);
    try {
      onSaved(await api<FeatureSettings>('/features', { method: 'PATCH', body }));
      reload(); // the other pages read the switches from the session
    } catch (e) {
      setError(e instanceof Error ? e : new Error('Something went wrong.'));
    } finally {
      setBusy(false);
    }
  };
  const slackMissing = !f.slackConfigured ? 'Set WARDORI_SLACK_WEBHOOK on the server first.' : !f.sla ? 'Turn on fix deadlines first.' : '';
  return (
    <section className="card">
      <h3>Flags</h3>
      <label className="radio">
        <input type="checkbox" checked={f.sla} disabled={busy} onChange={(e) => void change({ sla: e.target.checked })} />
        <span>
          Fix deadlines
          <small>Shows when each open issue must be fixed, and a filter for overdue issues.</small>
        </span>
      </label>
      <label className="radio">
        <input type="checkbox" checked={f.slaSlack} disabled={busy || (Boolean(slackMissing) && !f.slaSlack)} onChange={(e) => void change({ slaSlack: e.target.checked })} />
        <span>
          Slack message about overdue issues
          <small>At most one a day, with numbers and a link only. {slackMissing}</small>
        </span>
      </label>
      {error && <ErrorBox error={error} />}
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
