/**
 * SCP gate for the REST ledger write routes (hypotheses, work orders,
 * evidence, findings, retests). Those routes only redacted secrets before;
 * this middleware scans every string leaf of the request body with the board
 * scanner and refuses the request on an injection verdict, a budget overrun,
 * or a body too large or too deep to scan affordably. Caps are enforced
 * BEFORE any scan so a crafted body cannot stall the event loop (TW M2 /
 * Auditor H1). Responses carry a fixed code, never the offending content.
 */

import type { NextFunction, Request, Response } from 'express';
import { scanText } from './board-scanner.js';

/** Per-string cap, applied before scanning. Matches the scanner's safe size. */
export const LEDGER_GATE_MAX_STRING_CHARS = 65_536;
/** Per-body total over all string leaves. */
export const LEDGER_GATE_MAX_BODY_CHARS = 262_144;
export const LEDGER_GATE_MAX_STRINGS = 2_000;
export const LEDGER_GATE_MAX_DEPTH = 8;
/** Wall-clock budget for screening one body. */
export const LEDGER_GATE_DEADLINE_MS = 2_000;

export type LedgerGateCode = 'content_blocked' | 'content_over_budget';

/**
 * Collects every string leaf (object keys included) of a JSON body, enforcing
 * the depth, count, per-string and total-size caps as it walks. Returns
 * undefined (over budget) the moment any cap is exceeded, before scanning.
 */
function collectLeaves(body: unknown): string[] | undefined {
  const out: string[] = [];
  let chars = 0;
  const walk = (value: unknown, depth: number): boolean => {
    if (depth > LEDGER_GATE_MAX_DEPTH) return false;
    if (typeof value === 'string') {
      if (value.length > LEDGER_GATE_MAX_STRING_CHARS) return false;
      out.push(value);
      chars += value.length;
      return out.length <= LEDGER_GATE_MAX_STRINGS && chars <= LEDGER_GATE_MAX_BODY_CHARS;
    }
    if (Array.isArray(value)) return value.every((v) => walk(v, depth + 1));
    if (value && typeof value === 'object') {
      return Object.entries(value as Record<string, unknown>).every(([k, v]) => walk(k, depth + 1) && walk(v, depth + 1));
    }
    return true;
  };
  return walk(body, 0) ? out : undefined;
}

/** Returns a refusal code, or undefined if the body may proceed. */
export function screenLedgerBody(body: unknown): LedgerGateCode | undefined {
  const leaves = collectLeaves(body);
  if (!leaves) return 'content_over_budget';
  const deadline = Date.now() + LEDGER_GATE_DEADLINE_MS;
  for (const text of leaves) {
    if (text.length < 4) continue;
    const result = scanText(text, { maxChars: LEDGER_GATE_MAX_STRING_CHARS, deadline });
    if (result.budgetExhausted) return 'content_over_budget';
    if (result.tier === 'injection') return 'content_blocked';
  }
  return undefined;
}

export function ledgerContentGate(req: Request, res: Response, next: NextFunction): void {
  let code: LedgerGateCode | undefined;
  try {
    code = screenLedgerBody(req.body);
  } catch {
    // Any failure to screen (including a getter that throws or an oversize
    // string the scanner rejects) is a refusal, never a pass.
    code = 'content_blocked';
  }
  if (code) {
    res.status(422).json({ error: code });
    return;
  }
  next();
}
