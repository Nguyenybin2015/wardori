import { useState } from 'react';
import { api, useApi, type AIConfig } from '../../api';
import { Link } from '../../router';
import { useFlag } from '../../session';
import { Confirm, ErrorBox, ExtLink, Field, Icon, Load, useSubmit } from '../../ui';
import { NoKey } from './Tickets';

const MODELS: Record<string, string> = {
  'claude-opus-5-6': 'Claude Opus 5.6, the most capable',
  'claude-opus-5-5': 'Claude Opus 5.5, also with zero data retention',
  'claude-sonnet-5-6': 'Claude Sonnet 5.6, cheaper',
  'claude-haiku-5-5': 'Claude Haiku 5.5, the cheapest',
};

export function AI() {
  const config = useApi<AIConfig>('/ai');
  const [removed, setRemoved] = useState(0); // a new key empties the form
  const on = useFlag('aiTriage');
  return (
    <>
      <p className="intro">
        Members ask Claude, a model of Anthropic, whether an issue is likely a real problem. It answers with a suggestion and changes nothing. Wardori asks only when somebody chooses “Ask AI” on the page of an issue.
      </p>
      {!on && (
        <div className="notice">
          <Icon name="skip" />
          <p>
            AI triage is turned off. You can set it up here first, then turn it on under <Link to="/settings/feature-flags">Feature flags</Link>.
          </p>
        </div>
      )}
      <Load of={config} rows={5}>
        {(c) => <Form key={removed} c={c} onSaved={config.setData} onRemoved={(next) => { config.setData(next); setRemoved((x) => x + 1); }} />}
      </Load>
      <section className="card">
        <h3>What is sent</h3>
        <p>
          The description and scores of the issue, the package and what brings it in, the names of files, which functions of a package your code uses, and the lines of code that the issue page shows. Names of projects, repositories and people are not added, but the code can contain them. Issues about leaked secrets are never sent.
        </p>
        <p>
          Each question is billed to the account of your key, by its length. <ExtLink url="https://platform.claude.com/docs/en/about-claude/pricing">Prices of Anthropic</ExtLink>
        </p>
      </section>
    </>
  );
}

function Form({ c, onSaved, onRemoved }: { c: AIConfig; onSaved: (c: AIConfig) => void; onRemoved: (c: AIConfig) => void }) {
  const [v, setV] = useState({ key: '', model: c.model, dailyLimit: String(c.dailyLimit) });
  const [saved, setSaved] = useState(false);
  const [removing, setRemoving] = useState(false);
  const set = (k: keyof typeof v, value: string) => {
    setSaved(false);
    setV((x) => ({ ...x, [k]: value }));
  };
  const { busy, error, onSubmit } = useSubmit(async () => {
    setSaved(false);
    const next = await api<AIConfig>('/ai', { method: 'PUT', body: { model: v.model, dailyLimit: Number(v.dailyLimit), ...(v.key && { key: v.key }) } });
    onSaved(next);
    setV({ key: '', model: next.model, dailyLimit: String(next.dailyLimit) });
    setSaved(true);
  });
  return (
    <>
      <form className="card" onSubmit={onSubmit}>
        <h3>Anthropic</h3>
        {!c.available && <NoKey name="AI triage" secret="API key" />}
        <fieldset disabled={!c.available || busy}>
          <Field label="API key" hint={c.keySet ? 'Stored, and never shown. Leave empty to keep it.' : 'From the Claude Console. Stored encrypted and never shown again.'}>
            {(id, h) => <input id={id} type="password" required={!c.keySet} maxLength={500} value={v.key} placeholder={c.keySet ? 'Stored' : ''} onChange={(e) => set('key', e.target.value)} aria-describedby={h} autoComplete="new-password" />}
          </Field>
          <div className="pair">
            <Field label="Model" hint="Opus 5.6 needs an account that lets Anthropic keep requests for 30 days.">
              {(id, h) => (
                <select id={id} value={v.model} onChange={(e) => set('model', e.target.value)} aria-describedby={h}>
                  {c.models.map((m) => (
                    <option key={m} value={m}>
                      {MODELS[m] ?? m}
                    </option>
                  ))}
                </select>
              )}
            </Field>
            <Field label="Questions a day" hint="For the whole organisation. The day is counted in UTC.">
              {(id, h) => <input id={id} type="number" required min={1} max={1000} step={1} value={v.dailyLimit} onChange={(e) => set('dailyLimit', e.target.value)} aria-describedby={h} />}
            </Field>
          </div>
        </fieldset>
        <p className="muted">{`Used today: ${c.usedToday} of ${c.dailyLimit}`}</p>
        {error && <ErrorBox error={error} />}
        <div role="status" className={saved ? 'state ok' : undefined}>
          {saved && (
            <>
              <Icon name="ok" />
              Saved. Anthropic accepts the key for this model.
            </>
          )}
        </div>
        <div className="row">
          <button className="btn primary" disabled={busy || !c.available}>
            {busy ? 'Checking the key…' : 'Save'}
          </button>
          {c.keySet && (
            <button type="button" className="btn" onClick={() => setRemoving(true)}>
              Remove key
            </button>
          )}
        </div>
      </form>
      {removing && (
        <Confirm
          title="Remove the key?"
          action="Remove"
          onClose={() => setRemoving(false)}
          onConfirm={async () => {
            await api('/ai', { method: 'DELETE' });
            onRemoved(await api<AIConfig>('/ai'));
          }}
        >
          <p>Nobody can ask AI until a key is stored again. Suggestions that exist stay. To make the key useless everywhere, delete it in the Claude Console too.</p>
        </Confirm>
      )}
    </>
  );
}
