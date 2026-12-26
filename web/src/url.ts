/** Only http(s) URLs become links; anything else is shown as text. */
export function safeUrl(url: string | undefined): URL | null {
  if (!url) return null;
  try {
    const u = new URL(url);
    return u.protocol === 'https:' || u.protocol === 'http:' ? u : null;
  } catch {
    return null;
  }
}

export function safeHashPath(hash: string, origin: string): string | null {
  if (!hash.startsWith('#/')) return null;
  const raw = hash.slice(1);
  if (raw.startsWith('//') || raw.includes('\\') || /[\u0000-\u001f\u007f]/.test(raw)) return null;
  try {
    const base = new URL(origin);
    const resolved = new URL(raw, base);
    if (resolved.origin !== base.origin) return null;
    const out = resolved.pathname + resolved.search + resolved.hash;
    if (!out.startsWith('/') || out.startsWith('//')) return null;
    return out;
  } catch {
    return null;
  }
}
