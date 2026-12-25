import { useState } from 'react';
import { api, useApi, type Project } from '../../api';
import { Link } from '../../router';
import { atLeast, ROLE_HELP, ROLE_LABEL, useSession } from '../../session';
import { Env, ErrorBox, Field, Load, useSubmit } from '../../ui';

export function Account() {
  const { user } = useSession();
  return (
    <>
      <dl className="props wide">
        <dt>Email</dt>
        <dd className="break">{user.email}</dd>
        <dt>Organisation</dt>
        <dd>{user.org || 'Not named'}</dd>
        <dt>Role</dt>
        <dd>
          {ROLE_LABEL[user.role]}
          <small>{user.role === 'none' ? 'You see only the projects that a grant or a group gives you.' : `On every project. ${ROLE_HELP[user.role]}`}</small>
        </dd>
      </dl>
      {!atLeast(user.role, 'member') && <MyProjects />}
      {user.hasPassword === false ? <p className="muted">You sign in with single sign-on, so there is no password to change here.</p> : <Password />}
    </>
  );
}

function MyProjects() {
  const projects = useApi<Project[] | null>('/projects');
  return (
    <section className="block">
      <h3>Projects you can open</h3>
      <Load of={projects} rows={3}>
        {(d) =>
          !d?.length ? (
            <p className="muted">None yet. An administrator can give you a role or add you to a group.</p>
          ) : (
            <table className="list">
              <thead>
                <tr>
                  <th scope="col">Project</th>
                  <th scope="col">Environment</th>
                  <th scope="col">Your role</th>
                </tr>
              </thead>
              <tbody>
                {d.map((p) => (
                  <tr key={p.id}>
                    <td className="main">
                      <Link to={`/projects/${encodeURIComponent(p.id)}`}>{p.name}</Link>
                    </td>
                    <td>
                      <Env name={p.environment} />
                    </td>
                    <td>
                      {ROLE_LABEL[p.role]}
                      <small>{ROLE_HELP[p.role]}</small>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )
        }
      </Load>
    </section>
  );
}

function Password() {
  const [done, setDone] = useState(false);
  const { user } = useSession();
  const [formKey, setFormKey] = useState(0);
  const { busy, error, onSubmit } = useSubmit(async (f) => {
    setDone(false);
    if (f.get('new') !== f.get('again')) throw new Error('The two new passwords are not the same.');
    await api('/me/password', { method: 'POST', body: { current: String(f.get('current')), new: String(f.get('new')) } });
    setDone(true);
    setFormKey((k) => k + 1);
  });
  return (
    <section className="block">
      <h3>My password</h3>
      <form key={formKey} className="form" onSubmit={onSubmit}>
        <input type="hidden" name="username" autoComplete="username" value={user.email} />
        <Field label="Current password">{(id) => <input id={id} name="current" type="password" required autoComplete="current-password" />}</Field>
        <Field label="New password" hint="At least 12 characters.">
          {(id, h) => <input id={id} name="new" type="password" required minLength={12} autoComplete="new-password" aria-describedby={h} />}
        </Field>
        <Field label="New password again">{(id) => <input id={id} name="again" type="password" required autoComplete="new-password" />}</Field>
        {error && <ErrorBox error={error} />}
        <div role="status">{done && 'Password changed. Your other sessions were signed out.'}</div>
        <div>
          <button className="btn primary" disabled={busy}>
            Change password
          </button>
        </div>
      </form>
    </section>
  );
}
