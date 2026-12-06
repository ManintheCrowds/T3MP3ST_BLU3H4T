/**
 * One grammar and one length cap for every identifier-like board field.
 * Free text goes through the content gate; these fields never do, so they
 * are restricted to closed character sets with no whitespace or control
 * characters, and they are never echoed back in error messages.
 */

import { canonicalizeTarget } from '../governance/scope-match.js';

/** Node, intent, mission and asset ids (UUIDs fit). */
export const ID_FIELD = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$/;
/** Tool names as in the risk-tier map: lowercase, digits, `_ . -`. */
export const TOOL_FIELD = /^[a-z0-9][a-z0-9_.-]{0,63}$/;
/** Evidence-vault finding ids. */
export const FINDING_REF_FIELD = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/;
/** Operator archetype labels shown on approval prompts. */
export const ARCHETYPE_FIELD = /^[a-z][a-z0-9_-]{0,31}$/;

export class FieldError extends Error {
  constructor(readonly field: string) {
    super(`${field} is missing or malformed`);
    this.name = 'FieldError';
  }
}

export function checkField(value: unknown, grammar: RegExp, field: string): string {
  if (typeof value !== 'string' || !grammar.test(value)) throw new FieldError(field);
  return value;
}

/**
 * Canonical form of an intent target: a hostname, IP address or CIDR block,
 * optionally with a port and a plain path. URLs, userinfo, whitespace and
 * shell metacharacters are refused. Only the returned string is stored.
 */
export function canonicalIntentTarget(value: unknown): string {
  const parsed = canonicalizeTarget(value);
  if (!parsed || parsed.kind === 'url') throw new FieldError('target');
  return parsed.canonical;
}
