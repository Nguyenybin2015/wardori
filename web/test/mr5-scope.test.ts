import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  ALL,
  GROUP_EXTERNAL_NAME_MAX,
  isComplete,
  projectTokenScope,
  toScope,
  validateScopeDraft,
} from '../src/scopeLogic.ts';

test('V21/F14 projectTokenScope preserves empty environment as "" (not null)', () => {
  const scope = projectTokenScope({ name: 'api', environment: '' });
  assert.equal(scope.project, 'api');
  assert.strictEqual(scope.environment, '');
});

test('V21/F14 projectTokenScope preserves named environment', () => {
  assert.deepEqual(projectTokenScope({ name: 'api', environment: 'production' }), {
    project: 'api',
    environment: 'production',
  });
});

test('F14/F29 toScope and validation for ALL', () => {
  assert.deepEqual(toScope(ALL), { project: null, environment: null });
  assert.equal(isComplete(ALL), true);
  assert.equal(validateScopeDraft(ALL), null);
});

test('F14 toScope maps "-" environment sentinel to ""', () => {
  const draft = { mode: 'one' as const, name: 'api', environment: '-' };
  const scope = toScope(draft);
  assert.strictEqual(scope.project, 'api');
  assert.strictEqual(scope.environment, '');
  assert.equal(isComplete(draft), true);
});

test('F14 toScope maps empty environment in draft to null (all environments)', () => {
  const scope = toScope({ mode: 'one', name: 'api', environment: '' });
  assert.strictEqual(scope.project, 'api');
  assert.strictEqual(scope.environment, null);
});

test('F29 one-project mode rejects "*"', () => {
  const draft = { mode: 'one' as const, name: '*', environment: '' };
  assert.equal(isComplete(draft), false);
  assert.notEqual(validateScopeDraft(draft), null);
});

test('F29 one-project mode rejects trailing wildcard "foo*"', () => {
  const draft = { mode: 'one' as const, name: 'foo*', environment: '' };
  assert.equal(isComplete(draft), false);
  assert.notEqual(validateScopeDraft(draft), null);
});

test('F29 one-project mode rejects embedded wildcard "a*b"', () => {
  const draft = { mode: 'one' as const, name: 'a*b', environment: '' };
  assert.equal(isComplete(draft), false);
  assert.notEqual(validateScopeDraft(draft), null);
});

test('F29 prefix mode accepts "backend-" with environment "staging"', () => {
  const draft = { mode: 'prefix' as const, name: 'backend-', environment: 'staging' };
  assert.deepEqual(toScope(draft), { project: 'backend-*', environment: 'staging' });
  assert.equal(isComplete(draft), true);
  assert.equal(validateScopeDraft(draft), null);
});

test('F29 prefix mode rejects embedded wildcard "a*b"', () => {
  const draft = { mode: 'prefix' as const, name: 'a*b', environment: '' };
  assert.equal(isComplete(draft), false);
  assert.notEqual(validateScopeDraft(draft), null);
});

test('F29 prefix mode rejects wildcard-only "***"', () => {
  const draft = { mode: 'prefix' as const, name: '***', environment: '' };
  assert.equal(isComplete(draft), false);
  assert.notEqual(validateScopeDraft(draft), null);
});

test('F29 GROUP_EXTERNAL_NAME_MAX matches backend limit 200', () => {
  assert.equal(GROUP_EXTERNAL_NAME_MAX, 200);
});
