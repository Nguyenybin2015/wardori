// Applies the saved theme before first paint. A file, not inline, because of the CSP.
try {
  const t = localStorage.getItem('wardori-theme');
  if (t === 'light' || t === 'dark') document.documentElement.dataset.theme = t;
} catch {
  /* storage blocked: follow the system theme */
}
