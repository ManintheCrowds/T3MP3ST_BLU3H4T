import { describe, expect, it } from 'vitest';
import { canonicalizeTarget, isTargetInAuthorizedScope } from '../governance/scope-match.js';

describe('URL targets carry only network schemes (TW r2 N-7)', () => {
  const refused = ['file://app.example.invalid/etc/hosts', 'ftp://app.example.invalid/', 'gopher://app.example.invalid/', 'javascript://app.example.invalid/', 'ssh://app.example.invalid/', 'data://app.example.invalid/', 'x-custom+v1://app.example.invalid/'];
  it.each(refused)('refuses %s even when its host is in scope', (target) => {
    expect(canonicalizeTarget(target)).toBeUndefined();
    expect(isTargetInAuthorizedScope(target, ['app.example.invalid', '.example.invalid'])).toBe(false);
  });

  it.each(['http://app.example.invalid/', 'https://app.example.invalid/x', 'HTTPS://app.example.invalid/', 'HtTp://192.0.2.1:8080/'])('accepts %s', (target) => {
    expect(canonicalizeTarget(target)).toBeDefined();
  });

  it('a scope pattern with a non-network scheme is not accepted either', () => {
    expect(isTargetInAuthorizedScope('https://app.example.invalid/', ['ftp://app.example.invalid/'])).toBe(false);
    expect(isTargetInAuthorizedScope('ftp://app.example.invalid/', ['ftp://app.example.invalid/'])).toBe(false);
  });
});
