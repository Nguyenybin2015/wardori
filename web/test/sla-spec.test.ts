import assert from 'node:assert/strict';
import { test } from 'node:test';
import { dueLabel } from '../src/features.ts';

const NOW = new Date('2026-12-28T10:00:00.000Z');
const HOUR = 3_600_000;
const DAY = 24 * HOUR;
const label = (offset: number) => dueLabel(new Date(NOW.getTime() + offset).toISOString(), NOW);

test('A8 dueLabel is empty without a due date', () => {
  assert.equal(dueLabel(null, NOW), '');
});

test('A5 dueLabel says Due today for less than 24 hours left', () => {
  assert.equal(label(1), 'Due today');
  assert.equal(label(5 * HOUR), 'Due today');
  assert.equal(label(DAY - 1), 'Due today');
});

test('A5 dueLabel rounds the days left up', () => {
  assert.equal(label(DAY), 'Due in 1 day');
  assert.equal(label(DAY + 1), 'Due in 2 days');
  assert.equal(label(2 * DAY), 'Due in 2 days');
  assert.equal(label(4 * DAY + 1), 'Due in 5 days');
  assert.equal(label(5 * DAY), 'Due in 5 days');
  assert.equal(label(5 * DAY + 1), 'Due in 6 days');
});

test('A5 dueLabel says Overdue from the due moment on, for less than 24 hours', () => {
  assert.equal(label(0), 'Overdue');
  assert.equal(label(-1), 'Overdue');
  assert.equal(label(-DAY + 1), 'Overdue');
});

test('A5 dueLabel rounds the days overdue down', () => {
  assert.equal(label(-DAY), '1 day overdue');
  assert.equal(label(-2 * DAY + 1), '1 day overdue');
  assert.equal(label(-2 * DAY), '2 days overdue');
  assert.equal(label(-8 * DAY), '8 days overdue');
  assert.equal(label(-9 * DAY + 1), '8 days overdue');
});
