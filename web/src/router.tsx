import { createContext, useContext, useEffect, useState, type AnchorHTMLAttributes, type MouseEvent, type ReactNode } from 'react';
import { safeHashPath } from './url';

interface Loc {
  path: string;
  search: URLSearchParams;
}
const read = (): Loc => {
  // Links such as /#/issues/12 also work, for servers without an SPA fallback.
  const next = safeHashPath(location.hash, location.origin);
  if (next) {
    try {
      history.replaceState(null, '', next);
    } catch {
      /* ignore rejected history updates */
    }
  }
  return { path: location.pathname.replace(/\/+$/, '') || '/', search: new URLSearchParams(location.search) };
};
const Ctx = createContext<Loc>({ path: '/', search: new URLSearchParams() });
const EVENT = 'wardori:navigate';

export function navigate(to: string, opts: { replace?: boolean; keepScroll?: boolean } = {}) {
  history[opts.replace ? 'replaceState' : 'pushState'](null, '', to);
  dispatchEvent(new Event(EVENT));
  if (!opts.keepScroll) scrollTo(0, 0);
}

export function Router({ children }: { children: ReactNode }) {
  const [loc, setLoc] = useState(read);
  useEffect(() => {
    const on = () => setLoc(read());
    addEventListener('popstate', on);
    addEventListener('hashchange', on);
    addEventListener(EVENT, on);
    return () => {
      removeEventListener('popstate', on);
      removeEventListener('hashchange', on);
      removeEventListener(EVENT, on);
    };
  }, []);
  return <Ctx.Provider value={loc}>{children}</Ctx.Provider>;
}

export const useLocation = () => useContext(Ctx);

export function Link({ to, onClick, ...rest }: { to: string } & Omit<AnchorHTMLAttributes<HTMLAnchorElement>, 'href'>) {
  const click = (e: MouseEvent<HTMLAnchorElement>) => {
    onClick?.(e);
    if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || rest.target) return;
    e.preventDefault();
    navigate(to);
  };
  return <a href={to} onClick={click} {...rest} />;
}
