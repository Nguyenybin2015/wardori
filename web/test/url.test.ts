import assert from 'node:assert/strict';
import { test } from 'node:test';
import { safeUrl } from '../src/url.ts';

test('only http and https become links', () => {
  assert.equal(safeUrl('https://example.com/a')?.href, 'https://example.com/a');
  assert.equal(safeUrl('http://example.com')?.protocol, 'http:');
  for (const bad of ['javascript:alert(1)', ' JaVaScRiPt:alert(1)', 'data:text/html,x', '//example.com', 'nonsense', '', undefined]) {
    assert.equal(safeUrl(bad), null, String(bad));
  }
});
