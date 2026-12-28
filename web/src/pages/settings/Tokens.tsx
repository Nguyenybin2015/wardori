import { useState } from 'react';
import { describeScope } from '../../access';
import { api, useApi, type Project, type Token } from '../../api';
import { Link } from '../../router';
import { projectTokenScope } from '../../scopeLogic';
import { useFlag } from '../../session';
import { Confirm, Copy, Dialog, Empty, ErrorBox, Field, Icon, Load, shellQuote, Time, useSubmit } from '../../ui';
import { ALL, isComplete, Matches, ScopeFields, ScopeText, toScope, validateScopeDraft, type ScopeDraft } from './Scope';

export type NewToken = Token & { token: string };

export function Tokens() {
  const tokens = useApi<Token[] | null>('/tokens');
  const [created, setCreated] = useState<NewToken>();
  const [adding, setAdding] = useState(false);
  return (
    <>
      <div className="lead">
        <p>A token lets the CLI or a CI job send scan reports inside its scope only.</p>
        <button className="btn primary" onClick={() => setAdding(true)}>
          Create a token
        </button>
      </div>
      {created && <Reveal t={created} onClose={() => setCreated(undefined)} />}
      <Load of={tokens} rows={4}>
        {(d) =>
          !d?.length ? (
            <Empty title="No API tokens" />
          ) : (
            <TokenTable tokens={d} onRevoked={tokens.reload} />
          )
        }
      </Load>
      {adding && (
        <TokenDialog
          onClose={() => setAdding(false)}
          onDone={(t) => {
            setAdding(false);
            setCreated(t);
            tokens.reload();
          }}
        />
      )}
    </>
  );
}

/** The keys themselves, with revoke. Shared by the settings page and a project's own list. */
export function TokenTable({ tokens, onRevoked }: { tokens: Token[]; onRevoked: () => void }) {
  const [revoking, setRevoking] = useState<Token>();
  return (
    <>
      <table className="list">
        <thead>
          <tr>
            <th scope="col">Name</th>
            <th scope="col">Scope</th>
            <th scope="col">Expires</th>
            <th scope="col">Last used</th>
            <th scope="col">
              <span className="sr">Actions</span>
            </th>
          </tr>
        </thead>
        <tbody>
          {tokens.map((t) => (
            <tr key={t.id}>
              <td className="main break">
                {t.name}
                <small className="mono">{t.prefix}…</small>
              </td>
              <td className="wide-cell">
                <ScopeText project={t.project ?? null} environment={t.environment ?? null} />
              </td>
              <td data-l={t.expiresAt && new Date(t.expiresAt).getTime() < Date.now() ? undefined : 'Expires'}>
                {!t.expiresAt ? (
                  'Never'
                ) : new Date(t.expiresAt).getTime() < Date.now() ? (
                  <span className="state bad">
                    Expired <Time at={t.expiresAt} />
                  </span>
                ) : (
                  <Time at={t.expiresAt} />
                )}
              </td>
              <td data-l="Last used">
                <Time at={t.lastUsedAt} />
              </td>
              <td className="act">
                <button className="btn small" aria-label={`Revoke ${t.name}`} onClick={() => setRevoking(t)}>
                  Revoke
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {revoking && (
        <Confirm
          title={`Revoke ${revoking.name}?`}
          action="Revoke token"
          onClose={() => setRevoking(undefined)}
          onConfirm={async () => {
            await api(`/tokens/${encodeURIComponent(revoking.id)}`, { method: 'DELETE' });
            setRevoking(undefined);
            onRevoked();
          }}
        >
          <p>Anything that uses this token stops being able to send reports at once.</p>
        </Confirm>
      )}
    </>
  );
}

/** `forProject`: made on a project page, where a missing environment means the project has none. */
export function Reveal({ t, forProject, onClose }: { t: NewToken; forProject?: boolean; onClose: () => void }) {
  const upload = useFlag('reportUpload');
  // The CLI refuses to send a token over plain http, except to this machine.
  const plain = location.protocol === 'http:' && !['localhost', '127.0.0.1', '[::1]'].includes(location.hostname);
  const name = t.project && !t.project.endsWith('*') ? ` --project ${shellQuote(t.project)}` : '';
  const env = t.environment ?? (forProject ? '' : 'production');
  const scan = `wardori scan .${name}${env && ` --env ${shellQuote(env)}`} --push`;
  const commands = [`export WARDORI_URL=${shellQuote(location.origin)}`, `export WARDORI_TOKEN=${shellQuote(t.token)}`, scan].join('\n');
  const workflow = ['- name: Wardori scan', '  env:', `    WARDORI_URL: ${location.origin}`, '    WARDORI_TOKEN: ${{ secrets.WARDORI_TOKEN }}', '  run: |', `    ${scan}`].join('\n');
  return (
    <section className="reveal" aria-labelledby="reveal-h">
      <h3 id="reveal-h">Copy your new {forProject ? 'key' : 'token'} now</h3>
      <p>It is not stored in readable form, so it cannot be shown again.</p>
      <div className="cmd">
        <code>{t.token}</code>
        <Copy text={t.token} label="Copy token" />
      </div>
      <h3>Send a report</h3>
      {!upload && <p>Reports from CI are turned off, so the server refuses them until an administrator turns them on under Settings, Feature flags.</p>}
      <div className="cmd">
        <code>{commands}</code>
        <Copy text={commands} />
      </div>
      <p>
        This token covers {describeScope({ project: t.project ?? null, environment: t.environment ?? null })}. {t.environment !== null || forProject ? 'The server refuses a report for anything else.' : 'Set --env to the environment you scan.'}
      </p>
      {plain && <p>This server uses plain http, so the CLI refuses to send the token. Put the server behind https first.</p>}
      {/* GitHub would evaluate an expression inside a project name. */}
      {!scan.includes('${{') && (
        <>
          <h3>In GitHub Actions</h3>
          <p>
            Save the token as a repository secret named <code>WARDORI_TOKEN</code>. Then add this step after checkout, in a job where <code>wardori</code> is installed:
          </p>
          <div className="cmd">
            <code>{workflow}</code>
            <Copy text={workflow} />
          </div>
        </>
      )}
      <p className="muted">In other CI systems, keep the token in a masked secret variable, not in the repository.</p>
      <button className="btn" onClick={onClose}>
        I have copied it
      </button>
    </section>
  );
}

/** With `project`, the scope is fixed to exactly that project and cannot be widened here. */
export function TokenDialog({ project, onClose, onDone }: { project?: Project; onClose: () => void; onDone: (t: NewToken) => void }) {
  const projects = useApi<Project[] | null>(project ? null : '/projects');
  const scope = (d: ScopeDraft) => (project ? projectTokenScope(project) : toScope(d));
  const [draft, setDraft] = useState(ALL);
  // In a scope a final * means "starts with", so such a name cannot be the exact scope of a key.
  const inexact = project?.name.endsWith('*');
  const { busy, error, onSubmit } = useSubmit(async (f) => {
    if (!project) {
      const scopeErr = validateScopeDraft(draft);
      if (scopeErr) throw new Error(scopeErr);
    }
    const days = Number(f.get('days'));
    onDone(await api<NewToken>('/tokens', { method: 'POST', body: { name: String(f.get('name')).trim(), ...scope(draft), expiresInDays: days || null } }));
  });
  return (
    <Dialog title={project ? 'Create a scan key' : 'Create a token'} onClose={onClose}>
      <form onSubmit={onSubmit}>
        <Field label="Name" hint="Say where it is used, such as “GitHub Actions, api repo”.">
          {(id, h) => <input id={id} name="name" required maxLength={100} defaultValue={project && `ci ${project.name} ${project.environment}`.trim().slice(0, 100)} aria-describedby={h} autoComplete="off" />}
        </Field>
        {project ? (
          <div className="preview">
            {inexact && (
              <p className="warn">
                <Icon name="issues" />
                <span>This project name ends with *, which a key reads as “every project that starts with”. Rename the project to create a key for it alone.</span>
              </p>
            )}
            <p>
              This key can only send reports to {describeScope(scope(draft))}.
            </p>
            {!project.environment && (
              <p className="warn">
                <Icon name="issues" />
                <span>
                  {project.name} has no environment, so this key only covers {project.name} without an environment (not named environments such as production).
                </span>
              </p>
            )}
            <p>
              For a wider scope, use <Link to="/settings/tokens">API tokens</Link> in the settings.
            </p>
          </div>
        ) : (
          <ScopeFields value={draft} onChange={setDraft} projects={projects.data ?? []} />
        )}
        {projects.data && draft.mode !== 'all' && isComplete(draft) && (
          <div className="preview" role="status">
            <Matches scope={toScope(draft)} projects={projects.data} />
          </div>
        )}
        <Field label="Expires">
          {(id) => (
            <select id={id} name="days" defaultValue="90">
              <option value="30">In 30 days</option>
              <option value="90">In 90 days</option>
              <option value="365">In one year</option>
              <option value="">Never</option>
            </select>
          )}
        </Field>
        {error && <ErrorBox error={error} />}
        <footer>
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button className="btn primary" disabled={busy || inexact || (!project && !isComplete(draft))}>
            {project ? 'Create key' : 'Create token'}
          </button>
        </footer>
      </form>
    </Dialog>
  );
}
