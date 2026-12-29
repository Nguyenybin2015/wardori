import { useState, type ReactNode } from 'react';
import { api, guard, useApi, type Issue, type IssueDetail } from '../api';
import { Link } from '../router';
import { explainScore, percent } from '../score';
import { useFlag, useSession } from '../session';
import { Due, Owner } from './Issues';
import { Suggestion } from './Suggestion';
import { Ticket } from './Ticket';
import { cap, Copy, Dialog, Env, ErrorBox, ExtLink, Field, Icon, kindLabel, Load, n, PageHead, REACH, Sev, Time, useSubmit } from '../ui';

export function IssuePage({ id }: { id: string }) {
  const issue = useApi<IssueDetail>(`/findings/${encodeURIComponent(id)}`);
  return (
    <Load of={issue} rows={10} title="Issue">
      {(i) => <Body i={i} reload={issue.reload} />}
    </Load>
  );
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="sec">
      <h2>{title}</h2>
      {children}
    </section>
  );
}

/** Upgrade commands only for ecosystems where the version can be pinned directly, and only for plain names. */
function upgradeCommand(i: Issue): string | null {
  const p = i.package;
  if (!p?.fixedVersion || !p.direct || !/^[@\w./-]+$/.test(p.name) || p.name.startsWith('-') || !/^[\w.+-]+$/.test(p.fixedVersion)) return null;
  const v = p.fixedVersion;
  switch (p.ecosystem) {
    case 'npm':
      return `npm install ${p.dev ? '--save-dev ' : ''}${p.name}@${v}`;
    case 'pypi':
      return `pip install "${p.name}>=${v}"`;
    case 'go':
      return `go get ${p.name}@v${v.replace(/^v/, '')}`;
    case 'cargo':
      return `cargo update -p ${p.name} --precise ${v}`;
    default:
      return null;
  }
}

function Body({ i, reload }: { i: IssueDetail; reload: () => void }) {
  const [ignoring, setIgnoring] = useState(false);
  const canIgnore = useFlag('ignoreIssues');
  const owners = useFlag('riskOwner');
  const reopen = useSubmit(async () => {
    await guard(reload, async () => {
      await api(`/findings/${encodeURIComponent(i.id)}`, { method: 'PATCH', body: { status: 'open', reason: '', until: null } });
      reload();
    });
  });
  const p = i.package;
  const { file, startLine, endLine, snippet, resource, commit } = i.location;
  const command = upgradeCommand(i);
  const history = i.history ?? [];
  const score = explainScore(i);
  const reach = REACH[i.reachability ?? 'unknown'] ?? REACH.unknown;

  return (
    <>
      <PageHead
        title={i.title}
        back={
          <Link className="back" to={`/projects/${encodeURIComponent(i.projectId)}`}>
            <Icon name="back" />
            {i.projectName}
          </Link>
        }
        sub={
          <>
            <Sev s={i.severity} />
            <Env name={i.environment} />
            <span>{kindLabel(i.kind)}</span>
            <span className="mono">{i.ruleId}</span>
            {i.kev && <span className="tag kev">Known exploited</span>}
            {i.keyCheck?.status === 'active' && <span className="tag kev">Key still works</span>}
          </>
        }
      >
        {i.canTriage && canIgnore && i.status === 'open' && (
          <button className="btn" onClick={() => setIgnoring(true)}>
            Ignore
          </button>
        )}
        {i.canTriage && i.status === 'ignored' && i.ignoredBy !== 'policy' && (
          <button className="btn" disabled={reopen.busy} onClick={() => void reopen.run(new FormData())}>
            Reopen
          </button>
        )}
      </PageHead>
      {reopen.error && <ErrorBox error={reopen.error} />}
      {i.status === 'ignored' && (
        <div className="notice">
          <Icon name="skip" />
          <p>
            <b>Ignored</b> {i.ignoreUntil ? <>until <Time at={i.ignoreUntil} date /></> : 'with no end date'}
            {i.ignoreReason && <>: {i.ignoreReason}</>}
            {i.ignoredBy === 'policy' && ' The policy file of the project ignores it, so change it there.'}
            {i.ignoredBy === 'rule' && ' A rule of your organisation ignores it.'}
          </p>
        </div>
      )}
      {i.status === 'fixed' && (
        <div className="notice good">
          <Icon name="ok" />
          <p>
            <b>Fixed.</b> The last complete scan no longer found it (<Time at={i.fixedAt} />).
          </p>
        </div>
      )}

      <div className="detail">
        <div className="detail-main">
          <Section title="How to fix">
            {p?.fixedVersion ? (
              <p>
                Upgrade <b className="mono">{p.name}</b> from <span className="mono">{p.version}</span> to <b className="mono">{p.fixedVersion}</b> or later
                {!p.direct && p.path && p.path.length > 1 && (
                  <>
                    . It comes in through <span className="mono">{p.path[0]}</span>, so upgrade that dependency or override the version
                  </>
                )}
                .
              </p>
            ) : (
              p && i.kind !== 'license' && !i.remediation && <p>No fixed version has been published. Remove the package, or ignore this issue with a reason and an end date.</p>
            )}
            {i.remediation && <p className="prose">{i.remediation}</p>}
            {!p && !i.remediation && <p className="muted">The scanner gave no fix advice for this rule.</p>}
            {command && (
              <div className="cmd">
                <code>{command}</code>
                <Copy text={command} />
              </div>
            )}
          </Section>

          <Ticket i={i} reload={reload} />
          <Suggestion i={i} reload={reload} />

          {i.description && (
            <Section title="Description">
              <p className="prose">{i.description}</p>
            </Section>
          )}

          {(file || resource) && (
            <Section title="Location">
              <p className="mono break">
                {file}
                {startLine ? `:${startLine}${endLine && endLine !== startLine ? `-${endLine}` : ''}` : ''}
                {commit && ` (commit ${commit.slice(0, 7)})`}
              </p>
              {resource && (
                <p>
                  Resource <span className="mono break">{resource}</span>
                </p>
              )}
              {snippet && (
                <div className="snippet" tabIndex={0} role="region" aria-label="Code">
                  <ol style={{ counterReset: `ln ${(startLine ?? 1) - 1}` }}>
                    {snippet.replace(/\n$/, '').split('\n').map((line, x) => (
                      <li key={x}>
                        <code>{line || ' '}</code>
                      </li>
                    ))}
                  </ol>
                </div>
              )}
            </Section>
          )}

          {!!i.uses?.length && (
            <Section title="Used in your code">
              <ul className="uses">
                {i.uses.map((u) => (
                  <li key={`${u.name} ${u.file} ${u.line}`}>
                    <b className={u.name ? 'mono break' : undefined}>{u.name || 'Imported'}</b>
                    <span className="mono break">
                      {u.file}
                      {u.line > 0 && `:${u.line}`}
                    </span>
                    {u.inAdvisory && <span className="tag">Named in the advisory</span>}
                  </li>
                ))}
              </ul>
              <p className="muted">Wardori does not know which function is vulnerable. Compare these names with the advisory.</p>
            </Section>
          )}

          {p && (
            <Section title="Dependency path">
              {p.path?.length ? (
                <ol className="deps">
                  <li>{i.projectName}</li>
                  {p.path.map((x, k) => (
                    <li key={k} className="mono">
                      {x}
                      {k === (p.path?.length ?? 0) - 1 && <SevDot i={i} />}
                    </li>
                  ))}
                </ol>
              ) : (
                <p className="muted">{p.direct ? 'A direct dependency of this project.' : 'The scanner did not report which dependency brings this package in.'}</p>
              )}
            </Section>
          )}

          {!!i.references?.length && (
            <Section title="References">
              <ul className="refs">
                {i.references.map((r) => (
                  <li key={r}>
                    <ExtLink url={r} />
                  </li>
                ))}
              </ul>
            </Section>
          )}

          <Section title="History">
            {history.length === 0 ? (
              <p className="muted">No events recorded.</p>
            ) : (
              <ol className="events">
                {history.map((h, k) => (
                  <li key={k}>
                    <b>{cap(h.action.replace(/[._]/g, ' '))}</b> by {h.actor || 'Wardori'}, <Time at={h.at} />
                    {h.note && <p>{h.note}</p>}
                  </li>
                ))}
              </ol>
            )}
          </Section>
        </div>

        <aside className="detail-side" aria-label="Priority and facts">
          <section className="why">
            <h2>Why it ranks here</h2>
            <p className="score-big">
              <strong>{n(i.score)}</strong> <span>of 1,000</span>
            </p>
            <div className="meter" aria-hidden="true">
              <i style={{ width: `${Math.max(0, Math.min(100, i.score / 10))}%` }} />
            </div>
            <table>
              <tbody>
                {score.lines.map((l) => (
                  <tr key={l.label}>
                    <th scope="row">{cap(l.label)}</th>
                    <td className="num">{l.value}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {Math.abs(score.total - i.score) > 2 && <p className="muted">The recorded score is the one that counts. These lines add up to {n(Math.round(score.total))}, because the data changed or an older engine version set the score.</p>}
          </section>
          <dl className="props">
            {(i.kind === 'sca' || i.kind === 'container') && (
              <>
                <dt>CVSS</dt>
                <dd>{i.cvss ? i.cvss.toFixed(1) : 'Not scored'}</dd>
                <dt>EPSS</dt>
                <dd>{i.epss ? percent(i.epss) : 'No data'}</dd>
                <dt>Known exploited</dt>
                <dd>{i.kev ? 'Yes, in CISA KEV' : 'Not listed'}</dd>
                <dt>Reachability</dt>
                <dd>
                  {reach.label}
                  <small>{reach.help}</small>
                </dd>
              </>
            )}
            {i.keyCheck && (
              <>
                <dt>Key check</dt>
                <dd>
                  {i.keyCheck.status === 'active' ? (
                    <>
                      Worked on <Time at={i.keyCheck.at} date />, at {i.keyCheck.host}. Revoke it now.
                    </>
                  ) : (
                    <>
                      Refused by {i.keyCheck.host} on <Time at={i.keyCheck.at} date />. It may still work on a server of your own.
                    </>
                  )}
                </dd>
              </>
            )}
            {p && (
              <>
                <dt>Package</dt>
                <dd>
                  <span className="mono break">
                    {p.name}@{p.version}
                  </span>
                  <small>{[p.ecosystem, p.direct ? 'direct' : 'transitive', p.dev && 'development only'].filter(Boolean).join(', ')}</small>
                </dd>
                {!!p.licenses?.length && (
                  <>
                    <dt>Licence</dt>
                    <dd>{p.licenses.join(', ')}</dd>
                  </>
                )}
              </>
            )}
            {!!i.aliases?.length && (
              <>
                <dt>Also known as</dt>
                <dd className="mono">{i.aliases.join(', ')}</dd>
              </>
            )}
            {!!i.cwe?.length && (
              <>
                <dt>Weakness</dt>
                <dd>
                  {i.cwe.map((c) => {
                    const id = /^CWE-(\d+)$/.exec(c)?.[1];
                    return <div key={c}>{id ? <ExtLink url={`https://cwe.mitre.org/data/definitions/${id}.html`}>{c}</ExtLink> : c}</div>;
                  })}
                </dd>
              </>
            )}
            <dt>Found by</dt>
            <dd>{i.sources?.join(', ') || 'Not recorded'}</dd>
            <dt>First seen</dt>
            <dd>
              <Time at={i.firstSeen} />
            </dd>
            {i.dueAt && (
              <>
                <dt>Fix by</dt>
                <dd>
                  <Due i={i} />
                </dd>
              </>
            )}
            {owners && i.status === 'ignored' && (
              <>
                <dt>Owner</dt>
                <dd>
                  <Owner i={i} />
                </dd>
              </>
            )}
            <dt>Last seen</dt>
            <dd>
              <Time at={i.lastSeen} />
            </dd>
          </dl>
        </aside>
      </div>
      {ignoring && (
        <IgnoreDialog
          i={i}
          reload={reload}
          onClose={() => setIgnoring(false)}
          onDone={() => {
            setIgnoring(false);
            reload();
          }}
        />
      )}
    </>
  );
}

const SevDot = ({ i }: { i: Issue }) => <span className="tag vuln">Vulnerable{i.package?.fixedVersion ? `, fixed in ${i.package.fixedVersion}` : ''}</span>;

function IgnoreDialog({ i, reload, onClose, onDone }: { i: Issue; reload: () => void; onClose: () => void; onDone: () => void }) {
  const { user } = useSession();
  const withOwner = useFlag('riskOwner');
  const owners = useApi<{ id: number; email: string }[]>(withOwner ? `/projects/${encodeURIComponent(i.projectId)}/owners` : null);
  const tomorrow = new Date(Date.now() + 86_400_000);
  const min = `${tomorrow.getFullYear()}-${String(tomorrow.getMonth() + 1).padStart(2, '0')}-${String(tomorrow.getDate()).padStart(2, '0')}`;
  const { busy, error, onSubmit } = useSubmit(async (f) => {
    const reason = String(f.get('reason')).trim();
    const until = String(f.get('until'));
    const owner = Number(f.get('owner')) || null; // the server takes the caller when it is empty
    if (!reason) throw new Error('Give a reason.');
    // The chosen day is the last day of the ignore, in the user's time zone.
    await guard(reload, async () => {
      await api(`/findings/${encodeURIComponent(i.id)}`, { method: 'PATCH', body: { status: 'ignored', reason, until: until ? new Date(`${until}T23:59:59`).toISOString() : null, owner } });
      onDone();
    });
  });
  return (
    <Dialog title="Ignore this issue" onClose={onClose}>
      <form onSubmit={onSubmit}>
        <p>It leaves the open list and no longer counts towards the project's risk. The reason is kept in the audit log.</p>
        <Field label="Reason (required)">{(id) => <textarea id={id} name="reason" rows={3} required maxLength={1000} />}</Field>
        <Field label="Ignore until (optional)" hint="The issue opens again after this day. Leave empty for no end date.">
          {(id, h) => <input id={id} name="until" type="date" min={min} aria-describedby={h} />}
        </Field>
        {withOwner && (
          <Field label="Owner" hint="Who answers for this decision. Everyone who can see the project can be chosen.">
            {(id, h) => (
              <select key={owners.data ? 'loaded' : 'loading'} id={id} name="owner" defaultValue={user.id} aria-describedby={h}>
                {(owners.data ?? [{ id: user.id, email: user.email }]).map((o) => (
                  <option key={o.id} value={o.id}>
                    {o.email}
                  </option>
                ))}
              </select>
            )}
          </Field>
        )}
        {(error ?? owners.error) && <ErrorBox error={(error ?? owners.error)!} />}
        <footer>
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button className="btn primary" disabled={busy}>
            {busy ? 'Saving…' : 'Ignore issue'}
          </button>
        </footer>
      </form>
    </Dialog>
  );
}
