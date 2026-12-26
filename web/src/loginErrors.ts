export const SSO_ERRORS: Record<string, string> = Object.assign(Object.create(null) as Record<string, string>, {
  unavailable: 'Single sign-on is not set up for this organisation, or your identity provider cannot be reached. Check the organisation name, or try again in a few minutes.',
  denied: 'Your identity provider did not let you in, or you cancelled. If you should have access, ask whoever manages it.',
  expired: 'The sign-in took too long or was already used. Start again.',
  not_allowed: 'Your identity provider knows you, but this organisation does not accept your account. Your email may be missing, not verified, or in a domain that is not allowed. Ask a Wardori administrator.',
  failed: 'Single sign-on failed. Try again. If it keeps failing, an administrator can find the cause in the server log.',
});

export function ssoErrorMessage(code: string | null): string | null {
  if (code === null) return null;
  return Object.hasOwn(SSO_ERRORS, code) ? SSO_ERRORS[code]! : SSO_ERRORS.failed!;
}
