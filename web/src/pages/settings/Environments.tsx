import { useState } from 'react';
import { ENV_PATTERN, withEnv } from '../../access';
import { api, useApi, type Environment } from '../../api';
import { Link } from '../../router';
import { Confirm, Empty, Env, ErrorBox, Field, Load, plural, useSubmit } from '../../ui';

export function Environments() {
  const envs = useApi<Environment[] | null>('/environments');
  const [removing, setRemoving] = useState<Environment>();
  const [formKey, setFormKey] = useState(0);
  const add = useSubmit(async (f) => {
    await api('/environments', { method: 'POST', body: { name: String(f.get('name')) } });
    setFormKey((k) => k + 1);
    envs.reload();
  });
  return (
    <>
      <p className="intro">Environments let you filter results and give access to, for example, development only. The same application in two environments is two projects.</p>
      <form key={formKey} className="inline-form" onSubmit={add.onSubmit}>
        <Field label="New environment" hint="Small letters, digits and hyphens, 40 at most.">
          {(id, h) => <input id={id} name="name" required pattern={ENV_PATTERN} title="Small letters, digits and hyphens; starts with a letter or digit" aria-describedby={h} autoComplete="off" autoCapitalize="none" />}
        </Field>
        <button className="btn primary" disabled={add.busy}>
          Add
        </button>
      </form>
      {add.error && <ErrorBox error={add.error} />}
      <Load of={envs} rows={3}>
        {(d) =>
          !d?.length ? (
            <Empty title="No environments" />
          ) : (
            <table className="list">
              <thead>
                <tr>
                  <th scope="col">Environment</th>
                  <th scope="col">Projects</th>
                  <th scope="col">
                    <span className="sr">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {d.map((e) => (
                  <tr key={e.name}>
                    <td>
                      <Env name={e.name} />
                    </td>
                    <td>{e.projects ? <Link to={withEnv('/projects', e.name)}>{plural(e.projects, 'project')}</Link> : <span className="muted">None</span>}</td>
                    <td className="act">
                      {e.projects === 0 && (
                        <button className="btn small" aria-label={`Delete ${e.name}`} onClick={() => setRemoving(e)}>
                          Delete
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )
        }
      </Load>
      <p className="muted after">An environment can be deleted when no project, grant or API token uses it.</p>
      {removing && (
        <Confirm
          title={`Delete ${removing.name}?`}
          action="Delete environment"
          onClose={() => setRemoving(undefined)}
          onConfirm={async () => {
            await api(`/environments/${encodeURIComponent(removing.name)}`, { method: 'DELETE' });
            setRemoving(undefined);
            envs.reload();
          }}
        >
          <p>Reports that name this environment will be refused after this.</p>
        </Confirm>
      )}
    </>
  );
}
