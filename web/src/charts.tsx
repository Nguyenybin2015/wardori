import { useEffect, useRef, useState, type KeyboardEvent, type PointerEvent } from 'react';
import { SEVERITIES, type Counts, type TrendPoint } from './api';
import { cap, n } from './ui';

const STACK = ['critical', 'high', 'medium', 'low'] as const;
const H = 220;
const PAD = { l: 38, r: 10, t: 10, b: 26 };
const day = (d: string, long = false) =>
  new Date(`${d.slice(0, 10)}T00:00:00Z`).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', weekday: long ? 'short' : undefined, timeZone: 'UTC' });

function niceMax(v: number) {
  const step = [1, 2, 5, 10, 20, 25, 50, 100, 200, 250, 500, 1000, 2000, 5000, 10000, 20000, 50000].find((s) => v / s <= 4) ?? Math.ceil(v / 4);
  return { step, max: Math.max(step, Math.ceil(v / step) * step) };
}

export function Trend({ points }: { points: TrendPoint[] }) {
  const box = useRef<HTMLDivElement>(null);
  const [w, setW] = useState(0);
  const [at, setAt] = useState<number | null>(null);
  const [table, setTable] = useState(false);
  useEffect(() => {
    const el = box.current;
    if (!el) return;
    const ro = new ResizeObserver(() => setW(el.clientWidth));
    ro.observe(el);
    return () => ro.disconnect();
  }, [table]);

  const totals = points.map((p) => STACK.reduce((sum, s) => sum + p[s], 0));
  const { step, max } = niceMax(Math.max(1, ...totals));
  const last = points.length - 1;
  const x = (i: number) => PAD.l + (last ? (i / last) * (w - PAD.l - PAD.r) : 0);
  const y = (v: number) => H - PAD.b - (v / max) * (H - PAD.t - PAD.b);
  let base = points.map(() => 0);
  const layers = STACK.map((s) => {
    const low = base;
    const top = points.map((p, i) => (low[i] ?? 0) + p[s]);
    base = top;
    const line = top.map((v, i) => `${i ? 'L' : 'M'}${x(i).toFixed(1)} ${y(v).toFixed(1)}`).join('');
    const back = low.map((v, i) => `L${x(i).toFixed(1)} ${y(v).toFixed(1)}`).reverse().join('');
    return { s, line, area: `${line}${back}Z`, empty: points.every((p) => !p[s]) };
  });
  const ticks = Array.from({ length: Math.round(max / step) + 1 }, (_, i) => i * step);
  const every = Math.ceil(points.length / (w < 480 ? 4 : 6));
  const move = (e: PointerEvent<SVGSVGElement>) => {
    const px = e.clientX - e.currentTarget.getBoundingClientRect().left;
    setAt(Math.max(0, Math.min(last, Math.round(((px - PAD.l) / (w - PAD.l - PAD.r)) * last))));
  };
  const key = (e: KeyboardEvent) => {
    const next = { ArrowLeft: (at ?? last) - 1, ArrowRight: (at ?? -1) + 1, Home: 0, End: last }[e.key];
    if (next === undefined) return;
    e.preventDefault();
    setAt(Math.max(0, Math.min(last, next)));
  };
  const p = at === null ? undefined : points[at];
  const change = (totals[last] ?? 0) - (totals[0] ?? 0);

  return (
    <section className="panel">
      <header>
        <h2>Open issues, last 30 days</h2>
        <button className="link-btn" aria-pressed={table} onClick={() => setTable(!table)}>
          {table ? 'Show as chart' : 'Show as table'}
        </button>
      </header>
      {table ? (
        <div className="scroll trend-table" tabIndex={0} role="region" aria-label="Open issues by day">
          <table>
            <thead>
              <tr>
                <th scope="col">Day</th>
                {STACK.map((s) => (
                  <th scope="col" key={s} className="num">
                    {cap(s)}
                  </th>
                ))}
                <th scope="col" className="num">Total</th>
              </tr>
            </thead>
            <tbody>
              {points
                .map((q, i) => (
                  <tr key={q.date}>
                    <td>{day(q.date)}</td>
                    {STACK.map((s) => (
                      <td key={s} className="num">
                        {n(q[s])}
                      </td>
                    ))}
                    <td className="num">{n(totals[i])}</td>
                  </tr>
                ))
                .reverse()}
            </tbody>
          </table>
        </div>
      ) : (
        <>
          <ul className="legend">
            {STACK.map((s) => (
              <li key={s}>
                <i className={`fill-${s}`} />
                {cap(s)}
              </li>
            ))}
          </ul>
          <div className="chart" ref={box}>
            {w > 0 && (
              <svg
                width={w}
                height={H}
                tabIndex={0}
                role="img"
                aria-label={`Stacked area chart. ${n(totals[0])} open issues 30 days ago, ${n(totals[last])} today. Use the arrow keys to read each day.`}
                onPointerMove={move}
                onPointerDown={move}
                onPointerLeave={() => setAt(null)}
                onKeyDown={key}
                onBlur={() => setAt(null)}
              >
                {ticks.map((t) => (
                  <g key={t}>
                    <line className={t ? 'grid' : 'axis'} x1={PAD.l} x2={w - PAD.r} y1={y(t)} y2={y(t)} />
                    <text x={PAD.l - 8} y={y(t) + 4} textAnchor="end">
                      {n(t)}
                    </text>
                  </g>
                ))}
                {points.map((q, i) =>
                  (last - i) % every === 0 ? (
                    <text key={q.date} x={x(i)} y={H - 6} textAnchor={i === last ? 'end' : i === 0 ? 'start' : 'middle'}>
                      {day(q.date)}
                    </text>
                  ) : null,
                )}
                {layers.map((l) => !l.empty && <path key={l.s} className={`area stroke-${l.s}`} d={l.area} />)}
                {layers.map((l) => !l.empty && <path key={l.s} className={`line stroke-${l.s}`} d={l.line} />)}
                {at !== null && <line className="cross" x1={x(at)} x2={x(at)} y1={PAD.t} y2={H - PAD.b} />}
              </svg>
            )}
            {p && at !== null && (
              <div className={`tip ${x(at) > w / 2 ? 'left' : ''}`} style={{ left: x(at) }}>
                <b>{day(p.date, true)}</b>
                {[...STACK].reverse().map((s) => (
                  <div key={s}>
                    <i className={`fill-${s}`} />
                    <strong>{n(p[s])}</strong> {s}
                  </div>
                ))}
                <div className="sum">
                  <strong>{n(totals[at])}</strong> total
                </div>
              </div>
            )}
            <span className="sr" aria-live="polite">
              {p && `${day(p.date, true)}: ${STACK.map((s) => `${p[s]} ${s}`).join(', ')}`}
            </span>
          </div>
          <p className="caption">
            {change === 0 ? 'No net change' : `${n(Math.abs(change))} ${change > 0 ? 'more' : 'fewer'}`} than on {day(points[0]?.date ?? '')}.
          </p>
        </>
      )}
    </section>
  );
}

/** One whole split by severity, with a labelled legend that links to each part. */
export function SeverityBar({ counts }: { counts: Counts }) {
  const parts = SEVERITIES.filter((s) => counts[s]);
  return (
    <div className="sevbar" aria-hidden="true">
      {parts.map((s) => (
        <span key={s} className={`fill-${s}`} style={{ flexGrow: counts[s] }} title={`${n(counts[s])} ${s}`} />
      ))}
    </div>
  );
}
