import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { explainScore, percent } from '../src/score.ts';

// The Go engine is tested with the same file.
const cases = JSON.parse(readFileSync(new URL('../../internal/engine/testdata/scores.json', import.meta.url), 'utf8'));

test('the explanation adds up to the score of the engine', () => {
  assert.ok(cases.length > 0);
  for (const c of cases) assert.equal(Math.round(explainScore(c.finding).total), c.score, JSON.stringify(c.finding));
});

test('percent', () => {
  assert.equal(percent(0), '0.0%');
  assert.equal(percent(0.0004), '<0.1%');
  assert.equal(percent(0.052), '5.2%');
  assert.equal(percent(0.94), '94%');
});
