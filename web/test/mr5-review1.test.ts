import assert from 'node:assert/strict';
import { test } from 'node:test';
import { runBadge, summarizeScan } from '../src/scanState.ts';
import { safeHashPath } from '../src/url.ts';

const ORIGIN = 'https://wardori.example';

test('MR5-R2 safeHashPath rejects dot-segment paths that normalize to protocol-relative //host', () => {
  for (const hash of ['#/.//evil.com', '#/..//evil.com', '#/./..//evil.com', '#/a/..//evil.com']) {
    assert.equal(safeHashPath(hash, ORIGIN), null, `expected null for ${JSON.stringify(hash)}`);
  }
});

test('MR5-R2 safeHashPath accepts dot-segment path resolving to same-origin route', () => {
  assert.equal(safeHashPath('#/a/../issues/12', ORIGIN), '/issues/12');
});

test('MR5-R2 summarizeScan does not report Complete when done scan has no scanners', () => {
  const summary = summarizeScan({
    status: 'done',
    scanners: [],
    notes: [],
  });
  assert.equal(summary.complete, false);
  assert.equal(summary.incomplete, true);
  assert.equal(summary.badge.cls, 'bad');
  assert.ok(!summary.badge.label.includes('Complete'), `unexpected badge label: ${summary.badge.label}`);
  assert.ok(summary.banner !== null);
});

test('MR5-R2 summarizeScan does not report Complete when done scan only ran helper with no kinds', () => {
  const summary = summarizeScan({
    status: 'done',
    scanners: [
      { name: 'intel', kinds: [], status: 'ok', durationMs: 5 },
    ],
    notes: [],
  });
  assert.equal(summary.complete, false);
  assert.equal(summary.incomplete, true);
  assert.equal(summary.badge.cls, 'bad');
  assert.ok(!summary.badge.label.includes('Complete'), `unexpected badge label: ${summary.badge.label}`);
  assert.ok(summary.banner !== null);
});

test('MR5-R2 summarizeScan does not report Complete when only scanner with kinds was skipped', () => {
  const summary = summarizeScan({
    status: 'done',
    scanners: [
      { name: 'checkov', kinds: ['iac'], status: 'skipped', durationMs: 0 },
    ],
    notes: [],
  });
  assert.equal(summary.complete, false);
  assert.equal(summary.incomplete, true);
  assert.equal(summary.badge.cls, 'bad');
  assert.ok(!summary.badge.label.includes('Complete'), `unexpected badge label: ${summary.badge.label}`);
  assert.ok(summary.banner !== null);
});

test('MR5-R2 summarizeScan handles unknown scan status consistently with projectScanBadge', () => {
  const summary = summarizeScan({
    status: 'cancelled' as 'done',
    scanners: [],
    notes: [],
  });
  assert.equal(summary.complete, false);
  assert.equal(summary.incomplete, false);
  assert.deepEqual(summary.badge, { cls: 'wait', icon: 'skip', label: 'cancelled' });
  assert.equal(summary.banner, null);
});

test('MR5-R2 runBadge treats whitespace-only error on ok run as Partial', () => {
  assert.deepEqual(runBadge({ status: 'ok', error: '   ' }), {
    cls: 'bad',
    icon: 'issues',
    label: 'Partial',
  });
});

test('MR5-R2 summarizeScan treats whitespace-only scanner error on ok run as incomplete', () => {
  const summary = summarizeScan({
    status: 'done',
    scanners: [
      { name: 'trivy', kinds: ['sca'], status: 'ok', error: '   ', durationMs: 10 },
    ],
    notes: [],
  });
  assert.equal(summary.complete, false);
  assert.equal(summary.incomplete, true);
  assert.equal(summary.badge.cls, 'bad');
  assert.ok(!summary.badge.label.includes('Complete'), `unexpected badge label: ${summary.badge.label}`);
  assert.ok(summary.banner !== null);
});

test('MR5-R2 summarizeScan treats whitespace-only scan note as incomplete', () => {
  const summary = summarizeScan({
    status: 'done',
    scanners: [
      { name: 'trivy', kinds: ['sca'], status: 'ok', durationMs: 10 },
    ],
    notes: ['   '],
  });
  assert.equal(summary.complete, false);
  assert.equal(summary.incomplete, true);
  assert.equal(summary.badge.cls, 'bad');
  assert.ok(!summary.badge.label.includes('Complete'), `unexpected badge label: ${summary.badge.label}`);
  assert.ok(summary.banner !== null);
});
