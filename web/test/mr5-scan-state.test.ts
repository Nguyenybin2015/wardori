import assert from 'node:assert/strict';
import { test } from 'node:test';
import { projectCreateError, projectScanBadge, runBadge, summarizeScan } from '../src/scanState.ts';

function httpError(status: number, message: string): Error & { status: number } {
  return Object.assign(new Error(message), { status });
}

test('F11 projectScanBadge returns Not scanned for missing or empty status', () => {
  for (const lastScanStatus of [undefined, '']) {
    const badge = projectScanBadge({ lastScanStatus });
    assert.equal(badge.label, 'Not scanned');
    assert.equal(badge.cls, 'muted');
  }
});

test('F11 projectScanBadge returns Complete only when done and not partial', () => {
  const badge = projectScanBadge({ lastScanStatus: 'done', lastScanPartial: false });
  assert.equal(badge.label, 'Complete');
  assert.equal(badge.cls, 'ok');
});

test('F11 projectScanBadge returns Incomplete when done with lastScanPartial true', () => {
  const badge = projectScanBadge({ lastScanStatus: 'done', lastScanPartial: true });
  assert.equal(badge.label, 'Incomplete');
  assert.equal(badge.cls, 'bad');
  assert.notEqual(badge.label, 'Complete');
});

test('F11 projectScanBadge handles failed, running, and queued', () => {
  assert.equal(projectScanBadge({ lastScanStatus: 'failed' }).label, 'Failed');
  assert.equal(projectScanBadge({ lastScanStatus: 'failed' }).cls, 'bad');
  assert.equal(projectScanBadge({ lastScanStatus: 'running' }).label, 'Running');
  assert.equal(projectScanBadge({ lastScanStatus: 'running' }).cls, 'live');
  assert.equal(projectScanBadge({ lastScanStatus: 'queued' }).label, 'Queued');
  assert.equal(projectScanBadge({ lastScanStatus: 'queued' }).cls, 'wait');
});

test('F11 summarizeScan marks clean done scan (including skipped scanner with no kinds) as Complete', () => {
  const summary = summarizeScan({
    status: 'done',
    scanners: [
      { name: 'trivy', kinds: ['sca'], status: 'ok', durationMs: 120 },
      { name: 'grype', kinds: [], status: 'skipped', durationMs: 0 },
    ],
    notes: [],
  });
  assert.equal(summary.complete, true);
  assert.equal(summary.incomplete, false);
  assert.equal(summary.badge.label, 'Complete');
  assert.equal(summary.banner, null);
});

test('F11 summarizeScan flags status ok with error message as incomplete', () => {
  const summary = summarizeScan({
    status: 'done',
    scanners: [
      { name: 'opengrep', kinds: ['code'], status: 'ok', error: '1 file not analysed', durationMs: 250 },
    ],
    notes: [],
  });
  assert.equal(summary.complete, false);
  assert.equal(summary.incomplete, true);
  assert.ok(!summary.badge.label.includes('Complete'), `unexpected badge label: ${summary.badge.label}`);
  assert.equal(summary.badge.cls, 'bad');
  assert.ok(summary.banner !== null);
  assert.ok(summary.banner.detail.includes('opengrep'), `expected opengrep in: ${summary.banner.detail}`);
  assert.ok(!summary.banner.detail.includes('missing: .'), `malformed detail: ${summary.banner.detail}`);
});

test('F11 summarizeScan reports intel helper error without malformed missing: .', () => {
  const summary = summarizeScan({
    status: 'done',
    scanners: [
      { name: 'intel', kinds: [], status: 'error', error: 'feed unavailable', durationMs: 50 },
    ],
    notes: [],
  });
  assert.equal(summary.complete, false);
  assert.equal(summary.incomplete, true);
  assert.ok(!summary.badge.label.includes('Complete'), `unexpected badge label: ${summary.badge.label}`);
  assert.ok(summary.banner !== null);
  assert.ok(summary.banner.detail.includes('intel'), `expected intel in: ${summary.banner.detail}`);
  assert.ok(!summary.banner.detail.includes('missing: .'), `malformed detail: ${summary.banner.detail}`);
});

test('F11 summarizeScan reports reach helper error without malformed missing: .', () => {
  const summary = summarizeScan({
    status: 'done',
    scanners: [
      { name: 'reach', kinds: [], status: 'error', error: 'call graph failed', durationMs: 75 },
    ],
    notes: [],
  });
  assert.equal(summary.complete, false);
  assert.equal(summary.incomplete, true);
  assert.ok(!summary.badge.label.includes('Complete'), `unexpected badge label: ${summary.badge.label}`);
  assert.ok(summary.banner !== null);
  assert.ok(summary.banner.detail.includes('reach'), `expected reach in: ${summary.banner.detail}`);
  assert.ok(!summary.banner.detail.includes('missing: .'), `malformed detail: ${summary.banner.detail}`);
});

test('F11 summarizeScan reports non-helper error with kinds (trivy/sca)', () => {
  const summary = summarizeScan({
    status: 'done',
    scanners: [
      { name: 'trivy', kinds: ['sca'], status: 'error', error: 'exit 1', durationMs: 90 },
    ],
    notes: [],
  });
  assert.equal(summary.complete, false);
  assert.equal(summary.incomplete, true);
  assert.ok(summary.banner !== null);
  assert.ok(summary.banner.detail.includes('trivy'), `expected trivy in: ${summary.banner.detail}`);
  assert.ok(summary.banner.detail.includes('dependency'), `expected dependency in: ${summary.banner.detail}`);
  assert.ok(!summary.banner.detail.includes('missing: .'), `malformed detail: ${summary.banner.detail}`);
});

test('F11 summarizeScan reports non-helper error with empty kinds (target) without malformed missing: .', () => {
  const summary = summarizeScan({
    status: 'done',
    scanners: [
      { name: 'target', kinds: [], status: 'error', error: 'unreadable dir', durationMs: 10 },
    ],
    notes: [],
  });
  assert.equal(summary.complete, false);
  assert.equal(summary.incomplete, true);
  assert.ok(summary.banner !== null);
  assert.ok(summary.banner.detail.includes('target'), `expected target in: ${summary.banner.detail}`);
  assert.ok(!summary.banner.detail.includes('missing: .'), `malformed detail: ${summary.banner.detail}`);
});

test('F11 summarizeScan flags skipped scanner with kinds (checkov/iac) as incomplete', () => {
  const summary = summarizeScan({
    status: 'done',
    scanners: [
      { name: 'checkov', kinds: ['iac'], status: 'skipped', durationMs: 0 },
    ],
    notes: [],
  });
  assert.equal(summary.complete, false);
  assert.equal(summary.incomplete, true);
  assert.ok(summary.banner !== null);
  assert.ok(summary.banner.detail.includes('checkov'), `expected checkov in: ${summary.banner.detail}`);
});

test('F11 summarizeScan flags scan with notes as incomplete and surfaces note text', () => {
  const note = 'Untrusted .wardori.yml ignored exclude/scanners';
  const summary = summarizeScan({
    status: 'done',
    scanners: [
      { name: 'trivy', kinds: ['sca'], status: 'ok', durationMs: 100 },
    ],
    notes: [note],
  });
  assert.equal(summary.complete, false);
  assert.equal(summary.incomplete, true);
  assert.ok(!summary.badge.label.includes('Complete'), `unexpected badge label: ${summary.badge.label}`);
  assert.ok(summary.banner !== null);
  assert.ok(summary.banner.detail.includes(note), `expected note in: ${summary.banner.detail}`);
});

test('F11 summarizeScan keeps failed scan distinct from earlier scan results', () => {
  const summary = summarizeScan({
    status: 'failed',
    scanners: [],
    notes: [],
  });
  assert.equal(summary.complete, false);
  assert.equal(summary.badge.label, 'Failed');
  assert.ok(summary.banner !== null);
  assert.ok(summary.banner.headline.includes('failed'), `unexpected headline: ${summary.banner.headline}`);
  assert.ok(summary.banner.detail.includes('earlier scan'), `unexpected detail: ${summary.banner.detail}`);
});

test('F11 runBadge distinguishes clean ok, partial ok with error, error, and skipped', () => {
  assert.deepEqual(runBadge({ status: 'ok' }), { cls: 'ok', icon: 'ok', label: 'Succeeded' });
  const partial = runBadge({ status: 'ok', error: '1 file not analysed' });
  assert.deepEqual(partial, { cls: 'bad', icon: 'issues', label: 'Partial' });
  assert.notEqual(partial.label, 'Succeeded');
  assert.equal(runBadge({ status: 'error', error: 'boom' }).cls, 'bad');
  assert.equal(runBadge({ status: 'error', error: 'boom' }).label, 'Failed');
  assert.equal(runBadge({ status: 'skipped' }).cls, 'wait');
  assert.equal(runBadge({ status: 'skipped' }).label, 'Skipped');
});

test('F29 projectCreateError preserves detailed 403 server message for host Git token', () => {
  const detail = 'this server reads repositories on this host with its own token, so linking one needs the member role in the whole organisation';
  const err = httpError(403, detail);
  const out = projectCreateError(err);
  assert.ok(out instanceof Error);
  assert.equal(out.message, detail);
});

test('F29 projectCreateError replaces generic or empty 403 message with member role guidance', () => {
  for (const msg of ['', 'Request failed (HTTP 403).', 'your role does not allow this']) {
    const out = projectCreateError(httpError(403, msg));
    assert.ok(out instanceof Error);
    assert.ok(out.message.includes('member role'), `expected member role hint for ${JSON.stringify(msg)}, got: ${out.message}`);
  }
});

test('F29 projectCreateError leaves non-403 errors untouched', () => {
  const conflict = httpError(409, 'a project with this name already exists in this environment');
  assert.equal(projectCreateError(conflict), conflict);
});
