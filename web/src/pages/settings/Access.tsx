import { useState } from 'react';
import { describeGrant, describeScope, inScope } from '../../access';
import { api, ROLES, useApi, type Grant, type Group, type Project, type Role, type User } from '../../api';
import { Link } from '../../router';
import { atLeast, ROLE_HELP, ROLE_LABEL } from '../../session';
import { Confirm, Dialog, Empty, ErrorBox, Field, Icon, Load, Loading, Time, useSubmit } from '../../ui';
import { ALL, isComplete, Matches, ScopeFields, ScopeText, toScope, validateScopeDraft } from './Scope';

const who = (g: Pick<Grant, 'subjectType' | 'subjectName'>) => (g.subjectType === 'group' ? `Group ${g.subjectName}` : g.subjectName);

export function AccessPage() {
  const grants = useApi<Grant[] | null>('/grants');
  const projects = useApi<Project[] | null>('/projects');
  const [adding, setAdding] = useState(false);
  const [removing, setRemoving] = useState<Grant>();
  return (
    <>
      <div className="lead">
        <p>
          A grant gives one user or group a role on some projects. Grants only add access. The highest role from the organisation role and all grants counts.
        </p>
        <button className="btn primary" onClick={() => setAdding(true)}>
          Add a grant
        </button>
      </div>
      <Load of={grants} rows={5}>
        {(d) =>
          !d?.length ? (
            <Empty title="No grants yet">
              <p>
                Now only organisation roles give access, and they cover every project. Add a grant to give a team just its own projects, or just development. Example: {describeGrant('Group backend', 'member', { project: null, environment: 'development' }).text}
              </p>
            </Empty>
          ) : (
            <table className="list">
              <thead>
                <tr>
                  <th scope="col">Who</th>
                  <th scope="col">Role</th>
                  <th scope="col">Where</th>
                  <th scope="col">Added</th>
                  <th scope="col">
                    <span className="sr">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {d.map((g) => (
                  <tr key={g.id}>
                    <td className="main break">
                      {g.subjectName}
                      <small>{g.subjectType === 'group' ? 'Group' : 'User'}</small>
                    </td>
                    <td data-l="Role">{ROLE_LABEL[g.role]}</td>
                    <td className="wide-cell">
                      <ScopeText {...g} />
                      {projects.data && !projects.data.some((p) => inScope(p, g)) && (
                        <span className="warn">
                          <Icon name="issues" />
                          No project matches now
                        </span>
                      )}
                    </td>
                    <td data-l="Added">
                      <Time at={g.createdAt} />
                      {g.createdBy && <small className="break">by {g.createdBy}</small>}
                    </td>
                    <td className="act">
                      <button className="btn small" aria-label={`Remove: ${describeGrant(who(g), g.role, g).text}`} onClick={() => setRemoving(g)}>
                        Remove
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )
        }
      </Load>
      {adding && (
        <GrantDialog
          projects={projects.data ?? []}
          onClose={() => setAdding(false)}
          onDone={() => {
            setAdding(false);
            grants.reload();
          }}
        />
      )}
      {removing && (
        <Confirm
          title="Remove this grant?"
          action="Remove grant"
          onClose={() => setRemoving(undefined)}
          onConfirm={async () => {
            await api(`/grants/${encodeURIComponent(removing.id)}`, { method: 'DELETE' });
            setRemoving(undefined);
            grants.reload();
          }}
        >
          <p className="break">Now: {describeGrant(who(removing), removing.role, removing).text}</p>
          <p>This stops at once, unless another grant or the organisation role gives the same.</p>
        </Confirm>
      )}
    </>
  );
}

function GrantDialog({ projects, onClose, onDone }: { projects: Project[]; onClose: () => void; onDone: () => void }) {
  const users = useApi<User[] | null>('/users');
  const groups = useApi<Group[] | null>('/groups');
  const [subject, setSubject] = useState('');
  const [role, setRole] = useState<Role>('viewer');
  const [draft, setDraft] = useState(ALL);
  const admin = role === 'admin';
  const scope = admin ? { project: null, environment: null } : toScope(draft);
  const [type, id] = subject.split(':');
  const group = type === 'group' ? groups.data?.find((g) => String(g.id) === id) : undefined;
  const user = type === 'user' ? users.data?.find((u) => String(u.id) === id) : undefined;
  const name = group ? `Group ${group.name}` : user?.email;
  const { busy, error, onSubmit } = useSubmit(async () => {
    const target = group ?? user;
    if (!target) throw new Error('Choose a user or a group.');
    if (!admin) {
      const scopeErr = validateScopeDraft(draft);
      if (scopeErr) throw new Error(scopeErr);
    }
    await api('/grants', { method: 'POST', body: { subjectType: type, subjectId: target.id, role, ...scope } });
    onDone();
  });
  const preview = describeGrant(name ?? 'They', role, scope);
  const loadError = users.error ?? groups.error;
  return (
    <Dialog title="Add a grant" onClose={onClose}>
      <form onSubmit={onSubmit}>
        {loadError && <ErrorBox error={loadError} />}
        {!users.data || !groups.data ? (
          !loadError && <Loading rows={2} />
        ) : (
          <Field label="Who">
            {(fid) => (
              <select id={fid} value={subject} required onChange={(e) => setSubject(e.target.value)}>
                <option value="">Choose a group or a user</option>
                <optgroup label="Groups">
                  {groups.data?.map((g) => (
                    <option key={g.id} value={`group:${g.id}`}>
                      {g.name}
                    </option>
                  ))}
                </optgroup>
                <optgroup label="Users">
                  {users.data?.map((u) => (
                    <option key={u.id} value={`user:${u.id}`}>
                      {u.email}
                    </option>
                  ))}
                </optgroup>
              </select>
            )}
          </Field>
        )}
        <Field label="Role" hint={ROLE_HELP[role]}>
          {(fid, h) => (
            <select id={fid} value={role} onChange={(e) => setRole(e.target.value as Role)} aria-describedby={h}>
              {ROLES.filter((r) => r !== 'none').map((r) => (
                <option key={r} value={r}>
                  {ROLE_LABEL[r]}
                </option>
              ))}
            </select>
          )}
        </Field>
        {!admin && <ScopeFields value={draft} onChange={setDraft} projects={projects} />}
        {(admin || isComplete(draft)) && (
          <div className="preview" role="status">
            <p>
              <b className="break">{preview.text}</b> {preview.also}
            </p>
            {!admin && <Matches scope={scope} projects={projects} />}
            {user && atLeast(user.role, role) && (
              <p className="warn">
                <Icon name="issues" />
                <span>
                  This adds nothing: the organisation role “{ROLE_LABEL[user.role]}” already covers {describeScope({ project: null, environment: null })}. To limit this user, lower that role under <Link to="/settings/users">Users</Link>.
                </span>
              </p>
            )}
            {group && !group.members?.length && <p>This group has no members yet.</p>}
          </div>
        )}
        {error && <ErrorBox error={error} />}
        <footer>
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button className="btn primary" disabled={busy || (!admin && !isComplete(draft))}>
            Add grant
          </button>
        </footer>
      </form>
    </Dialog>
  );
}
