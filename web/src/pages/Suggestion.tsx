import { useState } from 'react';
import { api, guard, type IssueDetail, type Verdict } from '../api';
import { ErrorBox, Time, useSubmit } from '../ui';

const VERDICTS: Record<Verdict, string> = {
  likely_real: 'Likely a real problem',
  likely_not_a_problem: 'Likely not a problem',
  unclear: 'Unclear',
};

/** What AI said about an issue, and the button to ask it. Nothing if there is neither. */
export function Suggestion({ i, reload }: { i: IssueDetail; reload: () => void }) {
  const [answer, setAnswer] = useState<IssueDetail['suggestion']>(null); // until the issue is loaded again
  const s = answer && !(i.suggestion && new Date(i.suggestion.createdAt) >= new Date(answer.createdAt)) ? answer : i.suggestion;
  const ask = useSubmit(async () => {
    try {
      await guard(reload, async () => {
        setAnswer(await api(`/findings/${encodeURIComponent(i.id)}/suggestion`, { method: 'POST', body: {} }));
      });
    } finally {
      reload();
    }
  });
  if (!s && !i.canSuggest && !ask.error) return null;
  return (
    <section className="sec">
      <h2>AI suggestion</h2>
      {s && (
        <>
          <p>
            <b>{VERDICTS[s.verdict]}</b>
          </p>
          <p className="prose">{s.reason}</p>
          {!!s.checks.length && (
            <>
              <h3>Check first</h3>
              <ul className="look">
                {s.checks.map((c, k) => (
                  <li key={k}>{c}</li>
                ))}
              </ul>
            </>
          )}
          <p className="muted">
            {s.outdated && 'The issue has changed since. '}
            AI can be wrong. Nothing changes until a person decides. From {s.model}, asked by {s.createdBy}, <Time at={s.createdAt} />
          </p>
        </>
      )}
      {ask.error && <ErrorBox error={ask.error} />}
      {i.canSuggest && (
        <>
          <div className="row">
            <button type="button" className="btn" disabled={ask.busy} onClick={() => void ask.run(new FormData())}>
              {ask.busy ? 'Asking…' : s ? 'Ask again' : 'Ask AI'}
            </button>
          </div>
          <p role="status" className="muted">
            {ask.busy && 'Waiting for an answer. This can take a minute.'}
          </p>
          <p className="muted">Sends the details of this issue, including the code shown here, to Anthropic.</p>
        </>
      )}
    </section>
  );
}
