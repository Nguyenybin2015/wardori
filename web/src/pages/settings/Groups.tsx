import { useState } from 'react';
import { api, useApi, type Group, type User } from '../../api';
import { Link } from '../../router';
import { GROUP_EXTERNAL_NAME_MAX } from '../../scopeLogic';
import { Confirm, Dialog, Empty, ErrorBox, Field, Load, useSubmit } from '../../ui';

export function Groups() {
  const groups = useApi<Group[] | null>('/groups');
  const [editing, setEditing] = useState<Group | 'new'>();
  const [removing, setRemoving] = useState<Group>();
  return (
    <>
      <div className="lead">
        <p>
          A group gives several people the same access. Say what it can open under <Link to="/settings/access">Access</Link>.
        </p>
        <button className="btn primary" onClick={() => setEditing('new')}>
          Create a group
        </button>
      </div>
      <Load of={groups} rows={4}>
        {(d) =>
          !d?.length ? (
            <Empty title="No groups yet">
              <p>Create one per team, then map it to the same group at your identity provider so that members follow it on their own.</p>
            </Empty>
          ) : (
            <table className="list">
              <thead>
                <tr>
                  <th scope="col">Group</th>
                  <th scope="col">Members</th>
                  <th scope="col">Single sign-on group</th>
                  <th scope="col">
                    <span className="sr">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {d.map((g) => (
                  <tr key={g.id}>
                    <td className="main break">{g.name}</td>
                    <td className="break wide-cell">
                      {g.members?.length ? (
                        <ul>
                          {g.members.map((m) => (
                            <li key={`${m.id}${m.via}`}>
                              {m.email} {m.via === 'sso' && <span className="muted">(from single sign-on)</span>}
                            </li>
                          ))}
                        </ul>
                      ) : (
                        <span className="muted">No members</span>
                      )}
                    </td>
                    <td data-l="Single sign-on group">{g.externalName ? <span className="mono break">{g.externalName}</span> : <span className="muted">Not mapped</span>}</td>
                    <td className="act">
                      <button className="btn small" aria-label={`Edit ${g.name}`} onClick={() => setEditing(g)}>
                        Edit
                      </button>{' '}
                      <button className="btn small" aria-label={`Delete ${g.name}`} onClick={() => setRemoving(g)}>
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
        <GroupDialog
          group={editing === 'new' ? null : editing}
          onClose={() => setEditing(undefined)}
          onDone={() => {
            setEditing(undefined);
            groups.reload();
          }}
        />
      )}
      {removing && (
        <Confirm
          title={`Delete group ${removing.name}?`}
          action="Delete group"
          onClose={() => setRemoving(undefined)}
          onConfirm={async () => {
            await api(`/groups/${encodeURIComponent(removing.id)}`, { method: 'DELETE' });
            setRemoving(undefined);
            groups.reload();
          }}
        >
          <p>Its members lose the access that came from this group at once. Their accounts stay.</p>
        </Confirm>
      )}
    </>
  );
}

function GroupDialog({ group, onClose, onDone }: { group: Group | null; onClose: () => void; onDone: () => void }) {
  const users = useApi<User[] | null>('/users');
  const members = group?.members ?? [];
  const manual = new Set(members.filter((m) => m.via === 'manual').map((m) => String(m.id)));
  const synced = new Set(members.filter((m) => m.via === 'sso').map((m) => String(m.id)));
  const { busy, error, onSubmit } = useSubmit(async (f) => {
    const picked = new Set(f.getAll('member').map(String));
    const body = {
      name: String(f.get('name')).trim(),
      externalName: String(f.get('externalName')).trim() || null,
      memberIds: (users.data ?? []).filter((u) => picked.has(String(u.id))).map((u) => u.id),
    };
    await api(group ? `/groups/${encodeURIComponent(group.id)}` : '/groups', { method: group ? 'PUT' : 'POST', body });
    onDone();
  });
  return (
    <Dialog title={group ? `Edit ${group.name}` : 'Create a group'} onClose={onClose}>
      <form onSubmit={onSubmit}>
        <Field label="Name">{(id) => <input id={id} name="name" required maxLength={100} defaultValue={group?.name} autoComplete="off" />}</Field>
        <Field label="Single sign-on group (optional)" hint="The value your identity provider sends in the groups claim. Entra ID sends the object ID, not the name. Members then follow that group at each sign-in. Changing it removes the members that came from the old one.">
          {(id, h) => <input id={id} name="externalName" maxLength={GROUP_EXTERNAL_NAME_MAX} defaultValue={group?.externalName ?? ''} aria-describedby={h} autoComplete="off" />}
        </Field>
        <fieldset>
          <legend>Members</legend>
          <Load of={users} rows={3}>
            {(d) => (
              <div className="checks">
                {(d ?? []).map((u) => {
                  const id = String(u.id);
                  const auto = synced.has(id) && !manual.has(id);
                  return (
                    <label key={id} className="radio">
                      <input type="checkbox" name="member" value={id} defaultChecked={manual.has(id) || auto} disabled={auto} />
                      <span className="break">
                        {u.email}
                        {auto && <small>Follows single sign-on. Change it at the identity provider.</small>}
                      </span>
                    </label>
                  );
                })}
              </div>
            )}
          </Load>
        </fieldset>
        {error && <ErrorBox error={error} />}
        <footer>
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button className="btn primary" disabled={busy || !users.data}>
            {group ? 'Save' : 'Create group'}
          </button>
        </footer>
      </form>
    </Dialog>
  );
}
