import { api, ApiError, guard, type IssueDetail, type TicketTarget } from '../api';
import { ErrorBox, ExtLink, Field, Icon, Time, useSubmit } from '../ui';

const NAMES: Record<TicketTarget, { site: string; create: string }> = {
  jira: { site: 'Jira', create: 'Create Jira ticket' },
  github: { site: 'GitHub', create: 'Create GitHub issue' },
  gitlab: { site: 'GitLab', create: 'Create GitLab issue' },
  redmine: { site: 'Redmine', create: 'Create Redmine issue' },
  webhook: { site: 'The webhook', create: 'Send to webhook' },
};

/** The ticket of an issue, or the ways to create one. Nothing if there is neither. */
export function Ticket({ i, reload }: { i: IssueDetail; reload: () => void }) {
  const t = i.ticket;
  const path = `/findings/${encodeURIComponent(i.id)}/ticket`;
  const send = useSubmit(async (f) => {
    const url = f.get('url');
    try {
      await guard(reload, async () => {
        if (url) await api(path, { method: 'PUT', body: { url: String(url).trim() } });
        else await api(path, { method: 'POST', body: { target: f.get('target'), retry: !!t } });
      });
    } finally {
      reload(); // a failure can change the ticket too
    }
  });
  if (!t && !i.ticketTargets.length && !send.error) return null;
  const unconfirmed = t?.status === 'unknown' && send.error instanceof ApiError && send.error.status === 502; // the notice says it already
  const create = (target: TicketTarget) => {
    const f = new FormData();
    f.set('target', target);
    void send.run(f);
  };
  const addLink = t?.linkBase && i.canTriage && (
    <form onSubmit={send.onSubmit}>
      <Field label={t.status === 'unknown' ? 'It exists: add its link' : 'Add the link to the ticket'} hint={`Starts with ${t.linkBase}`}>
        {(id, h) => <input id={id} name="url" type="url" required pattern="https://.+" title="An address that starts with https://" aria-describedby={h} autoComplete="off" />}
      </Field>
      <button className="btn" style={{ marginTop: 8 }} disabled={send.busy}>
        Add link
      </button>
    </form>
  );
  const buttons = !!i.ticketTargets.length && (
    <div className="row">
      {i.ticketTargets.map((target) => (
        <button key={target} type="button" className="btn" disabled={send.busy} onClick={() => create(target)}>
          {NAMES[target].create}
          {t && ' again'}
        </button>
      ))}
    </div>
  );
  return (
    <section className="sec ticket">
      <h2>Ticket</h2>
      {t?.status === 'done' && !t.url && (
        <>
          <p>
            Sent to the webhook by {t.createdBy}, <Time at={t.createdAt} />. It gave no link.
          </p>
          {addLink}
          {buttons && <p>Nothing came of it:</p>}
          {buttons}
        </>
      )}
      {t?.status === 'done' && t.url && (
        <p>
          <ExtLink url={t.url}>{t.url.replace(/^https:\/\/([^/]+\/browse\/)?/, '')}</ExtLink> {t.target === 'webhook' ? 'through the webhook' : `in ${NAMES[t.target].site}`}, by {t.createdBy}, <Time at={t.createdAt} />
        </p>
      )}
      {t?.status === 'creating' && (
        <div className="notice">
          <Icon name="skip" />
          <p>{t.createdBy} is creating a ticket{t.target === 'webhook' ? ' through the webhook' : ` in ${NAMES[t.target].site}`}.</p>
          <button className="btn small" onClick={reload}>
            Refresh
          </button>
        </div>
      )}
      {t?.status === 'unknown' && (
        <div className="notice bad">
          <Icon name="issues" />
          <div>
            <p>
              <b>{NAMES[t.target].site} did not confirm the ticket.</b> {t.createdBy} asked for it <Time at={t.createdAt} />. It may exist, so look there first.
            </p>
            {addLink}
            {buttons && <p>It does not exist:</p>}
            {buttons}
          </div>
        </div>
      )}
      {!t && buttons}
      {send.busy && (
        <p role="status" className="muted">
          Waiting for an answer…
        </p>
      )}
      {send.error && !unconfirmed && <ErrorBox error={send.error} />}
    </section>
  );
}
