import type { Issue } from './api';

export interface ScoreLine {
  label: string;
  value: string;
}

/** Repeats the engine's published formula (docs/architecture.md) line by line. */
export function explainScore(i: Issue): { lines: ScoreLine[]; total: number } {
  const lines: ScoreLine[] = [];
  let total = 0;
  const add = (label: string, v: number) => {
    total += v;
    lines.push({ label, value: `+${Math.round(v)}` });
  };
  const times = (label: string, f: number) => {
    total *= f;
    lines.push({ label, value: `× ${f}` });
  };
  if (i.cvss) add(`CVSS ${i.cvss.toFixed(1)}`, i.cvss * 70);
  else add(`${i.severity} severity, no CVSS score`, { critical: 680, high: 540, medium: 350, low: 150, unknown: 200 }[i.severity] ?? 200);
  if (i.kev) add('Known to be exploited (CISA KEV)', 150);
  if (i.epss) add(`EPSS ${percent(i.epss)} chance of exploitation in 30 days`, 150 * i.epss);
  if (i.package?.fixedVersion) add('A fix is available', 50);
  if (i.reachability === 'called') add('Your code calls the vulnerable symbol', 100);
  if (i.reachability === 'imported') add('Your code imports the package', 40);
  if (i.reachability === 'not_called') times('No call to the vulnerable symbol', 0.5);
  if (i.reachability === 'not_imported') times('No import of the package found', 0.7);
  if (i.keyCheck?.status === 'active') add('The key still works', 300);
  if (i.package?.dev) times('Development dependency', 0.6);
  if (total > 1000) lines.push({ label: 'Highest possible score', value: '1,000' });
  return { lines, total: Math.max(0, Math.min(1000, total)) };
}

export const percent = (p: number) => (p > 0 && p < 0.001 ? '<0.1%' : `${(p * 100).toFixed(p < 0.1 ? 1 : 0)}%`);
