/**
 * Calls into the BoardContentGate with a deadline and a closed result check.
 *
 * Any way the gate can misbehave (throwing, hanging past the deadline, or
 * returning something outside the verdict schema) becomes one fixed
 * failure. The board then refuses the write or read: fail closed.
 */

import type { BoardWriteVerdict } from './content-gate.js';

export const DEFAULT_CONTENT_GATE_TIMEOUT_MS = 2_000;

/** Thrown by callGate and the verdict checks. The board maps it to BoardError('content_gate_failed'). */
export class ContentGateFailure extends Error {
  constructor(readonly cause: 'threw' | 'timeout' | 'malformed') {
    super('content gate failed');
    this.name = 'ContentGateFailure';
  }
}

/** Runs `fn` with a deadline. A throw or a timeout becomes ContentGateFailure. */
export async function callGate<T>(fn: () => Promise<T>, timeoutMs: number): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const deadline = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new ContentGateFailure('timeout')), timeoutMs);
    timer.unref?.();
  });
  try {
    const call = (async () => {
      try {
        return await fn();
      } catch (err) {
        throw err instanceof ContentGateFailure ? err : new ContentGateFailure('threw');
      }
    })();
    return await Promise.race([call, deadline]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

const isPlainObject = (value: unknown): value is Record<string, unknown> =>
  value !== null && typeof value === 'object' && !Array.isArray(value) && Object.getPrototypeOf(value) === Object.prototype;

const hasExactly = (value: Record<string, unknown>, keys: readonly string[]): boolean => {
  const own = Reflect.ownKeys(value);
  return own.length === keys.length && keys.every((key) => Object.hasOwn(value, key));
};

/** Accepts exactly { action: 'allow', text: string } or { action: 'reject', reason: string }. */
export function checkWriteVerdict(verdict: unknown): BoardWriteVerdict {
  if (isPlainObject(verdict)) {
    if (verdict.action === 'allow' && hasExactly(verdict, ['action', 'text']) && typeof verdict.text === 'string') {
      return { action: 'allow', text: verdict.text };
    }
    if (verdict.action === 'reject' && hasExactly(verdict, ['action', 'reason']) && typeof verdict.reason === 'string') {
      return { action: 'reject', reason: verdict.reason };
    }
  }
  throw new ContentGateFailure('malformed');
}

/** Accepts exactly { action: 'allow', view } (view checked separately) or { action: 'reject', reason: string }. */
export function checkReadVerdictShape(verdict: unknown): { action: 'allow'; view: unknown } | { action: 'reject'; reason: string } {
  if (isPlainObject(verdict)) {
    if (verdict.action === 'allow' && hasExactly(verdict, ['action', 'view'])) {
      return { action: 'allow', view: verdict.view };
    }
    if (verdict.action === 'reject' && hasExactly(verdict, ['action', 'reason']) && typeof verdict.reason === 'string') {
      return { action: 'reject', reason: verdict.reason };
    }
  }
  throw new ContentGateFailure('malformed');
}
