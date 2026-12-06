import { describe, expect, it } from 'vitest';
import { canonicalizeTarget, isTargetInAuthorizedScope } from '../governance/scope-match.js';

describe('target paths refuse traversal and hidden-NUL forms (Auditor r2 NIT-6)', () => {
  const bad = [
    'app.example.invalid/../admin',
    'app.example.invalid/a/../b',
    'app.example.invalid/./a',
    'app.example.invalid/a/..',
    'app.example.invalid/%00',
    'app.example.invalid/a%00b',
    'app.example.invalid/%2e%2e/admin',
    'app.example.invalid/%2E%2E/admin',
    'app.example.invalid/a%2fb',
    'app.example.invalid/a%5Cb',
    'app.example.invalid/%',
    'app.example.invalid/%4',
    'app.example.invalid/%zz',
    'app.example.invalid/%%41',
    '192.0.2.1/../x',
    '192.0.2.1:8080/%00',
    '[2001:db8::1]/../x',
    '[2001:db8::1]:443/%2e%2e/x',
  ];
  it.each(bad)('refuses %s', (target) => {
    expect(canonicalizeTarget(target)).toBeUndefined();
    expect(isTargetInAuthorizedScope(target, ['app.example.invalid', '192.0.2.1', '2001:db8::1'])).toBe(false);
  });

  const good = ['app.example.invalid/', 'app.example.invalid/a/b', 'app.example.invalid/a.b/c..d', 'app.example.invalid/%41/%7e', 'app.example.invalid/.hidden', 'app.example.invalid/a/...', '192.0.2.1:8080/ui/', '[2001:db8::1]/ui'];
  it.each(good)('still accepts %s', (target) => {
    expect(canonicalizeTarget(target)).toBeDefined();
  });
});
