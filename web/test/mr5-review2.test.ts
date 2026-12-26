import assert from 'node:assert/strict';
import { test } from 'node:test';
import { summarizeScan } from '../src/scanState.ts';

test('MR5-R3 summarizeScan treats empty string note [""] as incomplete', () => {
  const summary = summarizeScan({
    status: 'done',
    scanners: [
      { name: 'trivy', kinds: ['sca'], status: 'ok', durationMs: 10 },
    ],
    notes: [''],
  });
  assert.equal(summary.complete, false);
  assert.equal(summary.incomplete, true);
  assert.equal(summary.badge.cls, 'bad');
  assert.ok(!summary.badge.label.includes('Complete'), `unexpected badge label: ${summary.badge.label}`);
  assert.ok(summary.banner !== null);
  assert.ok(summary.banner.detail.length > 0, `expected non-empty banner detail, got ${JSON.stringify(summary.banner.detail)}`);
  assert.equal(summary.notes.length, 1);
});
