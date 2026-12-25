import { useState } from 'react';
import { api, ROLES, useApi, type Access, type Role, type User } from '../../api';
import { Link } from '../../router';
import { ROLE_HELP, ROLE_LABEL, useSession } from '../../session';
import { cap, Confirm, Dialog, Env, ErrorBox, Field, Load, plural, useSubmit } from '../../ui';

export function Users() {
  const { user: me } = useSession();
  const users = useApi<User[] | null>('/users');
  const [adding, setAdding] = useState(false);
  const [removing, setRemoving] = useState<User>();
  const [viewing, setViewing] = useState<User>();
  const [change, setChange] = useState<{ user: User; role: Role }>();
  const [said, setSaid] = useState('');
  const add = useSubmit(async (f) => {
    await api('/users', { method: 'POST', body: { email: String(f.get('email')).trim(), password: String(f.get('password')), role: String(f.get('role')) } });
    setAdding(false);
    users.reload();
  });
  const setRole = async (u: User, role: Role) => {
    await api(`/users/${encodeURIComponent(u.id)}`, { method: 'PATCH', body: { role } });
    setSaid(`${u.email} is now: ${ROLE_LABEL[role]}.`);
    users.reload();
  };
  const quick = useSubmit(async (f) => {
    const u = users.data?.find((x) => String(x.id) === f.get('id'));
    if (u) await setRole(u, f.get('role') as Role);
  });
  const pick = (user: User, role: Role) => {
    setSaid('');
    // Giving or taking away full control deserves a second look.
    if (role === 'admin' || user.role === 'admin') return setChange({ user, role });
    const f = new FormData();
    f.set('id', String(user.id));
    f.set('role', role);
    void quick.run(f);
  };
  return (
    <>
      <div className="lead">
        <p>
          The organisation role applies to every project. To give someone only some projects or environments, choose “{ROLE_LABEL.none}” here and add a grant under <Link to="/settings/access">Access</Link>.
        </p>
        <button className="btn primary" onClick={() => setAdding(true)}>
          Add a user
        </button>
      </div>
      {quick.error && <ErrorBox error={quick.error} />}
      <p className="said" role="status">
        {said}
      </p>
      <Load of={users} rows={4}>
        {(d) => (
          <table className="list">
            <thead>
              <tr>
                <th scope="col">Email</th>
                <th scope="col">Signs in with</th>
                <th scope="col">Organisation role</th>
                <th scope="col">
                  <span className="sr">Actions</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {(d ?? []).map((u) => (
                <tr key={u.id}>
                  <td className="main break">
                    {u.email}
                    {u.id === me.id && <small>You</small>}
                  </td>
                  <td className="badges">
                    {u.sso && <span className="tag">Single sign-on</span>}
                    {u.hasPassword && <span className="tag">Password</span>}
                    {!u.sso && !u.hasPassword && <span className="muted">Not signed in yet</span>}
                  </td>
                  <td>
                    {u.id === me.id ? (
                      ROLE_LABEL[u.role]
                    ) : (
                      <select aria-label={`Organisation role of ${u.email}`} value={u.role} disabled={quick.busy} onChange={(e) => pick(u, e.target.value as Role)}>
                        {ROLES.map((r) => (
                          <option key={r} value={r}>
                            {ROLE_LABEL[r]}
                          </option>
                        ))}
                      </select>
                    )}
                  </td>
                  <td className="act">
                    <button className="btn small" aria-label={`View access of ${u.email}`} onClick={() => setViewing(u)}>
                      View access
                    </button>{' '}
                    {u.id !== me.id && (
                      <button className="btn small" aria-label={`Remove ${u.email}`} onClick={() => setRemoving(u)}>
                        Remove
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Load>
      {viewing && <AccessDialog user={viewing} onClose={() => setViewing(undefined)} />}
      {change && (
        <Confirm
          title={change.role === 'admin' ? 'Make this user an administrator?' : 'Take away administrator rights?'}
          action={change.role === 'admin' ? 'Make administrator' : `Change to ${ROLE_LABEL[change.role].toLowerCase()}`}
          onClose={() => setChange(undefined)}
          onConfirm={async () => {
            await setRole(change.user, change.role);
            setChange(undefined);
          }}
        >
          <p>
            <b className="break">{change.user.email}</b> {change.role === 'admin' ? 'will be able to see every project and change everything in this organisation, including who has access.' : 'will lose access to settings at once.'}
          </p>
        </Confirm>
      )}
      {adding && (
        <Dialog title="Add a user" onClose={() => setAdding(false)}>
          <form onSubmit={add.onSubmit}>
            <p>People who use single sign-on do not need this. They get an account when they first sign in.</p>
            <Field label="Email">{(id) => <input id={id} name="email" type="email" required autoComplete="off" />}</Field>
            <Field label="Initial password" hint="At least 12 characters. Give it to the person over a safe channel.">
              {(id, h) => <input id={id} name="password" type="password" required minLength={12} aria-describedby={h} autoComplete="new-password" />}
            </Field>
            <fieldset>
              <legend>Organisation role, on every project</legend>
              {ROLES.map((r) => (
                <label key={r} className="radio">
                  <input type="radio" name="role" value={r} defaultChecked={r === 'viewer'} />
                  <span>
                    {ROLE_LABEL[r]}
                    <small>{ROLE_HELP[r]}</small>
                  </span>
                </label>
              ))}
            </fieldset>
            {add.error && <ErrorBox error={add.error} />}
            <footer>
              <button type="button" className="btn" onClick={() => setAdding(false)}>
                Cancel
              </button>
              <button className="btn primary" disabled={add.busy}>
                Add user
              </button>
            </footer>
          </form>
        </Dialog>
      )}
      {removing && (
        <Confirm
          title={`Remove ${removing.email}?`}
          action="Remove user"
          onClose={() => setRemoving(undefined)}
          onConfirm={async () => {
            await api(`/users/${encodeURIComponent(removing.id)}`, { method: 'DELETE' });
            setRemoving(undefined);
            users.reload();
          }}
        >
          <p>They are signed out at once. What they did stays in the audit log.</p>
          {removing.sso && <p>They can come back through single sign-on. To keep them out, also remove them at your identity provider.</p>}
        </Confirm>
      )}
    </>
  );
}

function AccessDialog({ user, onClose }: { user: User; onClose: () => void }) {
  const access = useApi<Access>(`/users/${encodeURIComponent(user.id)}/access`);
  return (
    <Dialog title={`What ${user.email} can open`} onClose={onClose} wide>
      <div className="dialog-body">
        <Load of={access} rows={4}>
          {(a) => (
            <>
              <p>
                Organisation role: <b>{ROLE_LABEL[a.orgRole]}</b>. {a.projects?.length ? `${plural(a.projects.length, 'project')}. The highest role counts.` : ''}
              </p>
              {!a.projects?.length ? (
                <p className="muted">This user cannot open any project now.</p>
              ) : (
                <table className="list">
                  <thead>
                    <tr>
                      <th scope="col">Project</th>
                      <th scope="col">Environment</th>
                      <th scope="col">Role</th>
                      <th scope="col">Because of</th>
                    </tr>
                  </thead>
                  <tbody>
                    {a.projects.map((p) => (
                      <tr key={p.id}>
                        <td className="main break">{p.name}</td>
                        <td>
                          <Env name={p.environment} />
                        </td>
                        <td>{ROLE_LABEL[p.role]}</td>
                        <td data-l="Because of">{p.via?.length ? cap(p.via.join(', ')) : '–'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </>
          )}
        </Load>
      </div>
    </Dialog>
  );
}
