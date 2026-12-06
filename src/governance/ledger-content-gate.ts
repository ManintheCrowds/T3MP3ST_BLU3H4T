/**
 * SCP gate for the REST ledger write routes (hypotheses, work orders,
 * evidence, findings). Those routes only redacted secrets before; this
 * middleware scans every string in the request body with the board scanner
 * first and refuses the request on an injection verdict, a budget overrun or
 * a body too large to scan. Responses carry a fixed code, never the content.
 */

import type { NextFunction, Request, Response } from 'express';
import { scanText } from './board-scanner.js';

export const LEDGER_GATE_MAX_STRINGS = 2_000;
export const LEDGER_GATE_MAX_CHARS = 1_000_000;
const MAX_DEPTH = 8;

export type LedgerGateCode = 'content_blocked' | 'content_over_budget';

/** Collects every string leaf (keys included) of a JSON body, bounded. Returns undefined if over budget. */
function stringLeaves(body: unknown): string[] | undefined {
  const out: string[] = [];
  let chars = 0;
  const walk = (value: unknown, depth: number): boolean => {
    if (depth > MAX_DEPTH) return false;
    if (typeof value === 'string') {
      out.push(value);
      chars += value.length;
      return out.length <= LEDGER_GATE_MAX_STRINGS && chars <= LEDGER_GATE_MAX_CHARS;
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
  const leaves = stringLeaves(body);
  if (!leaves) return 'content_over_budget';
  const deadline = Date.now() + 2_000;
  for (const text of leaves) {
    if (text.length < 4) continue;
    const result = scanText(text, { maxChars: LEDGER_GATE_MAX_CHARS, deadline });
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
    code = 'content_blocked';
  }
  if (code) {
    res.status(422).json({ error: code });
    return;
  }
  next();
}
