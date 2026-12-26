import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { SSO_ERRORS, ssoErrorMessage } from '../src/loginErrors.ts';
import { safeHashPath } from '../src/url.ts';

const ORIGIN = 'https://wardori.example';

test('V21/F24 safeHashPath rejects external, protocol-relative, backslash, control, and non-route hashes', () => {
  for (const hash of ['#//evil.com', '#/\\evil.com', '#///evil.com', '#/\t/evil', '#section', '']) {
    assert.equal(safeHashPath(hash, ORIGIN), null, `expected null for ${JSON.stringify(hash)}`);
  }
});

test('V21/F24 safeHashPath accepts normal same-origin hash routes', () => {
  assert.equal(safeHashPath('#/issues/12', ORIGIN), '/issues/12');
  assert.equal(safeHashPath('#/projects/5?environment=prod', ORIGIN), '/projects/5?environment=prod');
  assert.equal(safeHashPath('#/', ORIGIN), '/');
});

test('V21/F29 ssoErrorMessage returns failed message for prototype keys and unknown codes', () => {
  for (const code of ['toString', 'constructor', '__proto__', 'valueOf', 'hasOwnProperty', 'unknown_code']) {
    const msg = ssoErrorMessage(code);
    assert.equal(msg, SSO_ERRORS.failed, `unexpected message for ${code}: ${String(msg)}`);
    assert.ok(typeof msg === 'string' && !msg.includes('function') && !msg.includes('[native code]'));
  }
});

test('V21/F29 ssoErrorMessage returns specific message for known codes and null for null', () => {
  for (const code of ['not_allowed', 'unavailable', 'denied', 'expired'] as const) {
    assert.equal(ssoErrorMessage(code), SSO_ERRORS[code]);
  }
  assert.equal(ssoErrorMessage(null), null);
});

test("F29 mock/server.mjs CSP includes style-src-attr 'unsafe-inline'", () => {
  const serverSrc = readFileSync(new URL('../mock/server.mjs', import.meta.url), 'utf8');
  const cspLine = serverSrc.split('\n').find((line) => line.startsWith('const CSP = '));
  assert.ok(cspLine, 'mock/server.mjs should define const CSP');
  assert.ok(cspLine.includes("style-src-attr 'unsafe-inline'"), `CSP missing directive: ${cspLine}`);
});
