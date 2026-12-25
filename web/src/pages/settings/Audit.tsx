import { useState } from 'react';
import { useApi, type AuditEntry, type Page } from '../../api';
import { Empty, Load, Pager, Time } from '../../ui';

const LIMIT = 50;
export function Audit() {
  const [offset, setOffset] = useState(0);
  const data = useApi<Page<AuditEntry>>(`/audit?limit=${LIMIT}&offset=${offset}`);
  return (
    <Load of={data}>
      {(d) =>
        !d.items?.length ? (
          <Empty title="Nothing recorded yet" />
        ) : (
          <>
            <table className="list">
              <thead>
                <tr>
                  <th scope="col">When</th>
                  <th scope="col">Who</th>
                  <th scope="col">Action</th>
                  <th scope="col">Target</th>
                  <th scope="col">Detail</th>
                </tr>
              </thead>
              <tbody>
                {d.items.map((a, k) => (
                  <tr key={k}>
                    <td className="nowrap">
                      <Time at={a.at} />
                    </td>
                    <td className="break" data-l="Who">{a.actor}</td>
                    <td className="mono" data-l="Action">{a.action}</td>
                    <td className="break" data-l="Target">{a.target || '–'}</td>
                    <td className="break" data-l="Detail">{a.detail || '–'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <Pager total={d.total} limit={LIMIT} offset={offset} onChange={setOffset} />
          </>
        )
      }
    </Load>
  );
}
