import { Children, useEffect, useId, useRef, useState, type FormEvent, type ReactNode } from 'react';
import { envLabel, UNASSIGNED } from './access';
import { isAccessError, SEVERITIES, useApi, type Counts, type Environment, type Kind, type Reach, type Severity } from './api';
import { MARK, WORD, WORD_WIDTH } from './brand';
import { Link, navigate, useLocation } from './router';
import { safeUrl } from './url';

export const n = (v: number | undefined) => (v ?? 0).toLocaleString('en-US');
export const plural = (v: number, one: string, many = `${one}s`) => `${n(v)} ${v === 1 ? one : many}`;
export const cap = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);

export const KIND_LABEL: Record<Kind, string> = {
  sca: 'Dependency',
  code: 'Code',
  container: 'Container',
  iac: 'Infrastructure',
  secret: 'Secret',
  license: 'Licence',
};
export const kindLabel = (k: string) => KIND_LABEL[k as Kind] ?? k;
export const REACH: Record<Reach, { label: string; help: string }> = {
  called: { label: 'Called', help: 'The call graph shows your code calls the vulnerable symbol.' },
  imported: { label: 'Imported', help: 'Your code imports this package. Whether it calls the vulnerable part is not known.' },
  unknown: { label: 'Not known', help: 'Reachability could not be determined.' },
  not_imported: { label: 'Not imported', help: 'A direct dependency, but no import of it was found in your code.' },
  not_called: { label: 'Not called', help: 'The call graph found no call to the vulnerable symbol.' },
};

const PATHS = {
  overview: 'M2 13.5h12M3.5 11V7.5M8 11V2.500M12.5 11V5.500',
  projects: 'M2 4.500 8 1.500l6 3v7l-6 3-6-3zM2 4.500l6 3 6-3M8 7.500v7',
  issues: 'M8 1.800 14.600 13.500H1.400zM8 6.300v3.400M8 11.500v.1',
  settings: 'M2 4.500h6M12 4.500h2M2 11.500h2M8 11.500h6M10 2.500v4M6 9.500v4',
  key: 'M10.5 2a3.5 3.5 0 1 0 0 7 3.5 3.5 0 0 0 0-7zM8 8l-5.500 5.500M4.500 11.500 6 13',
  close: 'M3.500 3.500l9 9M12.500 3.500l-9 9',
  copy: 'M5.500 5.500h8v8h-8zM10.500 5.500v-3h-8v8h3',
  ok: 'M3 8.500l3.200 3.200L13 4.800',
  skip: 'M3.500 8h9',
  ext: 'M6 3H3v10h10v-3M9 2.500h4.500V7M13.300 2.700 7.500 8.500',
  search: 'M7 2.500a4.500 4.500 0 1 0 0 9 4.500 4.500 0 0 0 0-9zM10.300 10.300l3.400 3.400',
  back: 'M9.500 3.500 5 8l4.500 4.500',
  next: 'M6.500 3.500 11 8l-4.500 4.500',
  upgrades: 'M8 13.500v-10M3.500 8 8 3.500 12.500 8',
} as const;
export function Icon({ name }: { name: keyof typeof PATHS }) {
  return (
    <svg className="icon" viewBox="0 0 16 16" aria-hidden="true">
      <path d={PATHS[name]} />
    </svg>
  );
}

export function Mark({ className }: { className?: string }) {
  return (
    <svg className={className} viewBox="0 0 64 64" aria-hidden="true">
      <path className="mk-hi" d={MARK.stone} />
      <path className="mk-lo" d={MARK.shade} />
      <path className="mk-line" d={MARK.line} />
    </svg>
  );
}
export function Logo() {
  return (
    <svg className="logo" viewBox={`0 0 ${WORD_WIDTH} 64`} role="img" aria-label="Wardori">
      <path className="mk-hi" d={MARK.stone} />
      <path className="mk-lo" d={MARK.shade} />
      <path className="mk-line" d={MARK.line} />
      <path fill="currentColor" d={WORD} />
    </svg>
  );
}

/** Severity as a cairn: one to four stacked stones, so it reads without colour. */
export function SevGlyph({ s }: { s: Severity }) {
  const level = { critical: 4, high: 3, medium: 2, low: 1, unknown: 0 }[s] ?? 0;
  const slabs = ['M0.500 10.700h13l.5 2.800H0z', 'M1.600 7.400h10.800l.5 2.500H1.100z', 'M2.900 4.100h8.200l.5 2.500H2.400z', 'M4.500 .800h5l.6 2.500H3.900z'];
  return (
    <svg className={`sev-glyph sev-${s}`} viewBox="0 0 14 14" aria-hidden="true">
      {slabs.map((d, i) => (
        <path key={d} d={d} className={i < level ? 'on' : 'off'} />
      ))}
    </svg>
  );
}
export function Sev({ s }: { s: Severity }) {
  return (
    <span className="sev">
      <SevGlyph s={s} />
      {cap(s)}
    </span>
  );
}

/** Compact counts, e.g. in the projects table. */
export function SevCounts({ counts }: { counts?: Counts }) {
  const shown = SEVERITIES.filter((s) => s !== 'unknown' || counts?.unknown);
  if (!counts || shown.every((s) => !counts[s])) return <span className="muted">None open</span>;
  return (
    <ul className="sev-counts">
      {shown.map((s) => (
        <li key={s} className={counts[s] ? '' : 'zero'} title={`${n(counts[s])} ${s}`}>
          <SevGlyph s={s} />
          {n(counts[s])}
          <span className="sr"> {s}</span>
        </li>
      ))}
    </ul>
  );
}

/** Always the name in words. Production is set bolder because mistakes cost most there. */
export function Env({ name }: { name: string | undefined }) {
  if (!name) return <span className="muted">{envLabel('')}</span>;
  return <span className={`env ${/^prod/.test(name) ? 'solid' : ''}`}>{name}</span>;
}

/** Filters the page by environment. The choice lives in the URL. */
export function EnvPicker({ drop = [] }: { drop?: string[] }) {
  const { path, search } = useLocation();
  const envs = useApi<Environment[] | null>('/environments');
  const value = search.get('environment') ?? '';
  const names = (envs.data ?? []).map((e) => e.name);
  const pick = (v: string) => {
    const next = new URLSearchParams(search);
    for (const k of ['page', ...drop]) next.delete(k);
    v ? next.set('environment', v) : next.delete('environment');
    const s = next.toString().replaceAll('%2C', ',');
    navigate(path + (s && `?${s}`), { keepScroll: true });
  };
  return (
    <label className="env-pick">
      <span>Environment</span>
      <select value={value} onChange={(e) => pick(e.target.value)} className={value ? 'set' : undefined}>
        <option value="">All</option>
        {names.map((e) => (
          <option key={e}>{e}</option>
        ))}
        <option value={UNASSIGNED}>{envLabel('')}</option>
        {value && value !== UNASSIGNED && !names.includes(value) && <option>{value}</option>}
      </select>
    </label>
  );
}

/** Shell quoting for commands that people copy. */
export const shellQuote = (s: string) => (/^[\w./:@-]+$/.test(s) && !s.startsWith('-') ? s : `'${s.replaceAll("'", `'\\''`)}'`);

const RTF = new Intl.RelativeTimeFormat('en', { numeric: 'auto' });
const UNITS: [Intl.RelativeTimeFormatUnit, number][] = [
  ['year', 31536000],
  ['month', 2592000],
  ['day', 86400],
  ['hour', 3600],
  ['minute', 60],
];
export function Time({ at, date }: { at: string | null | undefined; date?: boolean }) {
  const d = at ? new Date(at) : null;
  if (!d || Number.isNaN(d.getTime())) return <span className="muted">Never</span>;
  const full = d.toLocaleString('en-GB', { dateStyle: 'medium', timeStyle: 'short' });
  const secs = (d.getTime() - Date.now()) / 1000;
  const unit = UNITS.find(([, size]) => Math.abs(secs) >= size);
  return (
    <time dateTime={d.toISOString()} title={full}>
      {date ? d.toLocaleDateString('en-GB', { dateStyle: 'medium' }) : unit ? RTF.format(Math.round(secs / unit[1]), unit[0]) : 'just now'}
    </time>
  );
}
export function duration(ms: number) {
  if (ms < 1000) return `${ms} ms`;
  const s = ms / 1000;
  return s < 60 ? `${s.toFixed(1)} s` : `${Math.floor(s / 60)} min ${Math.round(s % 60)} s`;
}

export function ExtLink({ url, children }: { url: string; children?: ReactNode }) {
  const u = safeUrl(url);
  if (!u) return <span className="break">{children ?? url}</span>;
  return (
    <a className="break" href={u.href} target="_blank" rel="noopener noreferrer">
      {children ?? url}
      <Icon name="ext" />
      <span className="sr"> (opens in a new tab)</span>
    </a>
  );
}

export function PageHead({ title, children, back, sub }: { title: string; children?: ReactNode; back?: ReactNode; sub?: ReactNode }) {
  const ref = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    document.title = `${title} · Wardori`;
  }, [title]);
  // Move focus to the new page's heading so that screen readers announce it.
  useEffect(() => ref.current?.focus({ preventScroll: true }), []);
  return (
    <header className="page-head">
      <div>
        {back}
        <h1 ref={ref} tabIndex={-1}>
          {title}
        </h1>
        {sub && <div className="sub">{sub}</div>}
      </div>
      {Children.toArray(children).length > 0 && <div className="actions">{children}</div>}
    </header>
  );
}

export function Loading({ rows = 6, label = 'Loading' }: { rows?: number; label?: string }) {
  return (
    <div className="skeleton" role="status">
      <span className="sr">{label}…</span>
      {Array.from({ length: rows }, (_, i) => (
        <span key={i} aria-hidden="true" />
      ))}
    </div>
  );
}
export function ErrorBox({ error, retry }: { error: Error; retry?: () => void }) {
  return (
    <div className="notice bad" role="alert">
      <Icon name="issues" />
      <p>{cap(error.message)}</p>
      {retry && (
        <button className="btn small" onClick={retry}>
          Try again
        </button>
      )}
    </div>
  );
}
/** A detail page whose item is missing: deleted, or hidden because access was removed. */
function Gone({ what }: { what: string }) {
  return (
    <Empty title={`This ${what} is not available`}>
      <p>It was deleted, or you do not have access to it any more. An administrator can check your access.</p>
      <Link className="btn" to={`/${what}s`}>
        Go to {what}s
      </Link>
    </Empty>
  );
}
export function Empty({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="empty">
      <Mark />
      <h2>{title}</h2>
      {children}
    </div>
  );
}

/** Shows loading, error or content. Stale content stays visible during a refetch. */
export function Load<T>({
  of,
  children,
  rows,
  title,
}: {
  of: { data?: T; error?: Error; loading: boolean; reload: () => void };
  children: (data: T) => ReactNode;
  rows?: number;
  /** Set on detail pages: names the page while there is no item to do so. */
  title?: 'Issue' | 'Project';
}) {
  if (title && of.data === undefined && isAccessError(of.error))
    return (
      <>
        <PageHead title={title} />
        <Gone what={title.toLowerCase()} />
      </>
    );
  return (
    <>
      {title && of.error && of.data === undefined && <PageHead title={title} />}
      {of.error && <ErrorBox error={of.error} retry={of.reload} />}
      {of.data === undefined ? (
        !of.error && <Loading rows={rows} />
      ) : (
        <div className={of.loading ? 'stale' : undefined} aria-busy={of.loading}>
          {children(of.data)}
        </div>
      )}
    </>
  );
}

export function Pager({ total, limit, offset, onChange }: { total: number; limit: number; offset: number; onChange: (offset: number) => void }) {
  if (total <= limit && offset === 0) return null;
  return (
    <nav className="pager" aria-label="Pages">
      <span>
        {n(Math.min(offset + 1, total))}–{n(Math.min(offset + limit, total))} of {n(total)}
      </span>
      <button className="btn small" disabled={offset === 0} onClick={() => onChange(Math.max(0, offset - limit))}>
        <Icon name="back" />
        Previous
      </button>
      <button className="btn small" disabled={offset + limit >= total} onClick={() => onChange(offset + limit)}>
        Next
        <Icon name="next" />
      </button>
    </nav>
  );
}

export function Dialog({ title, onClose, children, wide }: { title: string; onClose: () => void; children: ReactNode; wide?: boolean }) {
  const ref = useRef<HTMLDialogElement>(null);
  const id = useId();
  useEffect(() => {
    const el = ref.current;
    const opener = document.activeElement;
    if (el && !el.open) el.showModal();
    return () => {
      el?.close();
      if (opener instanceof HTMLElement) opener.focus();
    };
  }, []);
  return (
    <dialog
      ref={ref}
      className={wide ? 'wide' : undefined}
      aria-labelledby={id}
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
    >
      <header>
        <h2 id={id}>{title}</h2>
        <button type="button" className="icon-btn" aria-label="Close" onClick={onClose}>
          <Icon name="close" />
        </button>
      </header>
      {children}
    </dialog>
  );
}

export function Field({ label, hint, children }: { label: string; hint?: string; children: (id: string, hintId: string | undefined) => ReactNode }) {
  const id = useId();
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      {children(id, hint ? `${id}-h` : undefined)}
      {hint && <small id={`${id}-h`}>{hint}</small>}
    </div>
  );
}

/** Form submit with a busy flag and an error message. */
export function useSubmit(fn: (form: FormData) => Promise<void>) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<Error | null>(null);
  const alive = useRef(true);
  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
    };
  }, []);
  const run = async (form: FormData) => {
    setBusy(true);
    setError(null);
    try {
      await fn(form);
    } catch (e) {
      if (alive.current) setError(e instanceof Error ? e : new Error('Something went wrong.'));
    } finally {
      if (alive.current) setBusy(false);
    }
  };
  const onSubmit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    void run(new FormData(e.currentTarget));
  };
  return { busy, error, onSubmit, run };
}

export function Confirm({ title, action, onConfirm, onClose, children }: { title: string; action: string; onConfirm: () => Promise<void>; onClose: () => void; children: ReactNode }) {
  const { busy, error, onSubmit } = useSubmit(onConfirm);
  return (
    <Dialog title={title} onClose={onClose}>
      <form onSubmit={onSubmit}>
        <div>{children}</div>
        {error && <ErrorBox error={error} />}
        <footer>
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button className="btn danger" disabled={busy}>
            {action}
          </button>
        </footer>
      </form>
    </Dialog>
  );
}

export function Copy({ text, label = 'Copy' }: { text: string; label?: string }) {
  const [state, setState] = useState<'idle' | 'done' | 'failed'>('idle');
  useEffect(() => {
    if (state === 'idle') return;
    const t = setTimeout(() => setState('idle'), 2500);
    return () => clearTimeout(t);
  }, [state]);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setState('done');
    } catch {
      setState('failed'); // the clipboard API is missing on plain http
    }
  };
  return (
    <button type="button" className="btn small" onClick={copy}>
      <Icon name={state === 'done' ? 'ok' : 'copy'} />
      <span aria-live="polite">{state === 'done' ? 'Copied' : state === 'failed' ? 'Select and copy by hand' : label}</span>
    </button>
  );
}
