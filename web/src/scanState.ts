import type { Kind, Project, Scan, ScannerRun } from './api';

export interface ScanBadge {
  cls: 'ok' | 'bad' | 'wait' | 'live' | 'muted';
  icon: 'ok' | 'issues' | 'skip' | null;
  label: string;
}
export interface ScanBanner {
  headline: string;
  detail: string;
  linkLabel: string;
}
export interface ScanSummary {
  complete: boolean;
  incomplete: boolean;
  badge: ScanBadge;
  banner: ScanBanner | null;
  notes: string[];
}

export const KIND_LABELS: Record<Kind, string> = {
  sca: 'Dependency',
  code: 'Code',
  container: 'Container',
  iac: 'Infrastructure',
  secret: 'Secret',
  license: 'Licence',
};

export function projectScanBadge(p: Pick<Project, 'lastScanStatus'> & { lastScanPartial?: boolean }): ScanBadge {
  const status = p.lastScanStatus;
  if (!status) return { cls: 'muted', icon: null, label: 'Not scanned' };
  switch (status) {
    case 'done':
      return p.lastScanPartial
        ? { cls: 'bad', icon: 'issues', label: 'Incomplete' }
        : { cls: 'ok', icon: 'ok', label: 'Complete' };
    case 'failed':
      return { cls: 'bad', icon: 'issues', label: 'Failed' };
    case 'running':
      return { cls: 'live', icon: 'skip', label: 'Running' };
    case 'queued':
      return { cls: 'wait', icon: 'skip', label: 'Queued' };
    default:
      return { cls: 'wait', icon: 'skip', label: status };
  }
}

export function runBadge(r: Pick<ScannerRun, 'status' | 'error'>): ScanBadge {
  switch (r.status) {
    case 'ok':
      return (r.error ?? '') !== ''
        ? { cls: 'bad', icon: 'issues', label: 'Partial' }
        : { cls: 'ok', icon: 'ok', label: 'Succeeded' };
    case 'error':
      return { cls: 'bad', icon: 'issues', label: 'Failed' };
    case 'skipped':
      return { cls: 'wait', icon: 'skip', label: 'Skipped' };
    default:
      return { cls: 'wait', icon: 'skip', label: r.status };
  }
}

function isHelperRun(r: ScannerRun): boolean {
  return (r.name === 'intel' || r.name === 'reach') && (r.kinds ?? []).length === 0;
}

export function summarizeScan(
  scan: (Pick<Scan, 'status' | 'scanners'> & { notes?: string[] | null }) | undefined,
): ScanSummary {
  if (!scan || !scan.status) {
    return {
      complete: false,
      incomplete: false,
      badge: { cls: 'muted', icon: null, label: 'Not scanned' },
      banner: null,
      notes: [],
    };
  }
  if (scan.status === 'failed') {
    return {
      complete: false,
      incomplete: false,
      badge: { cls: 'bad', icon: 'issues', label: 'Failed' },
      banner: {
        headline: 'The latest scan failed.',
        detail: 'The results below come from an earlier scan.',
        linkLabel: 'See what went wrong',
      },
      notes: [],
    };
  }
  if (scan.status === 'running') {
    return {
      complete: false,
      incomplete: false,
      badge: { cls: 'live', icon: 'skip', label: 'Running' },
      banner: null,
      notes: [],
    };
  }
  if (scan.status === 'queued') {
    return {
      complete: false,
      incomplete: false,
      badge: { cls: 'wait', icon: 'skip', label: 'Queued' },
      banner: null,
      notes: [],
    };
  }
  if (scan.status !== 'done') {
    return {
      complete: false,
      incomplete: false,
      badge: { cls: 'wait', icon: 'skip', label: scan.status },
      banner: null,
      notes: [],
    };
  }
  const runs = scan.scanners ?? [];
  const failed = runs.filter((s) => s.status === 'error' && !isHelperRun(s));
  const helperErrors = runs.filter((s) => s.status === 'error' && isHelperRun(s));
  const partialOk = runs.filter((s) => s.status === 'ok' && (s.error ?? '') !== '');
  const skippedWithKinds = runs.filter((s) => s.status === 'skipped' && (s.kinds ?? []).length > 0);
  const noneRan = !runs.some((s) => s.status === 'ok' && (s.kinds ?? []).length > 0);
  const notes = [...(scan.notes ?? [])];
  const incomplete =
    failed.length > 0 ||
    helperErrors.length > 0 ||
    partialOk.length > 0 ||
    skippedWithKinds.length > 0 ||
    noneRan ||
    notes.length > 0;
  if (!incomplete) {
    return {
      complete: true,
      incomplete: false,
      badge: { cls: 'ok', icon: 'ok', label: 'Complete' },
      banner: null,
      notes: [],
    };
  }
  const severe = failed.length > 0 || partialOk.length > 0 || skippedWithKinds.length > 0 || noneRan;
  let badgeLabel = 'Partial (warnings)';
  if (failed.length > 0) {
    const countLabel = failed.length === 1 ? '1 scanner' : `${failed.length} scanners`;
    badgeLabel = `Incomplete, ${countLabel} failed`;
  } else if (severe) {
    badgeLabel = 'Incomplete';
  }
  const parts: string[] = [];
  if (failed.length > 0) {
    const kinds = [...new Set(failed.flatMap((s) => s.kinds ?? []))].map((k) => KIND_LABELS[k] ?? k);
    const names = failed.map((s) => s.name).join(', ');
    parts.push(
      kinds.length > 0
        ? `${names} failed (may miss: ${kinds.join(', ').toLowerCase()}).`
        : `${names} failed.`,
    );
  }
  if (partialOk.length > 0) {
    parts.push(`${partialOk.map((s) => s.name).join(', ')} reported warnings or skipped files.`);
  }
  if (skippedWithKinds.length > 0) {
    parts.push(`${skippedWithKinds.map((s) => s.name).join(', ')} skipped.`);
  }
  if (noneRan && failed.length === 0 && partialOk.length === 0 && skippedWithKinds.length === 0) {
    parts.push('No scanners produced results for this scan.');
  }
  if (helperErrors.length > 0) {
    parts.push(`${helperErrors.map((s) => s.name).join(', ')} enrichment failed (rankings may be less accurate).`);
  }
  if (notes.length > 0) {
    const visibleNotes = notes.map((n) => n.trim()).filter(Boolean);
    parts.push(visibleNotes.length > 0 ? visibleNotes.join(' ') : 'The scan recorded warnings.');
  }
  return {
    complete: false,
    incomplete: true,
    badge: { cls: 'bad', icon: 'issues', label: badgeLabel },
    banner: {
      headline: severe ? 'The latest scan is incomplete.' : 'The latest scan finished with warnings.',
      detail: parts.join(' '),
      linkLabel: 'See the scan',
    },
    notes,
  };
}

export function projectCreateError(e: unknown): unknown {
  if (typeof e === 'object' && e !== null && 'status' in e && (e as { status?: unknown }).status === 403) {
    const msg = 'message' in e && typeof (e as { message?: unknown }).message === 'string'
      ? (e as { message: string }).message.trim()
      : '';
    if (!msg || msg === 'Request failed (HTTP 403).' || msg === 'your role does not allow this') {
      return new Error('You cannot create a project with this name in this environment. You need the member role there.');
    }
  }
  return e;
}

/** How long a project was not scanned; '' when that is not too long. */
export function staleLabel(p: Pick<Project, 'lastScanAt' | 'stale'>, now: Date): string {
  if (!p.stale) return '';
  if (!p.lastScanAt) return 'Never scanned';
  const days = Math.floor((now.getTime() - new Date(p.lastScanAt).getTime()) / 86_400_000);
  return `Not scanned for ${days} ${days === 1 ? 'day' : 'days'}`;
}
