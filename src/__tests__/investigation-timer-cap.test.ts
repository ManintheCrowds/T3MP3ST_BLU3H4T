import { describe, expect, it } from 'vitest';
import { BoardError, InvestigationBoard } from '../investigation/board.js';
import { ClaimGate } from '../investigation/claim-gate.js';
import { MAX_TIMER_MS } from '../investigation/limits.js';
import { BoardAuthority } from '../investigation/principals.js';
import { allowAllGate } from './helpers/board-gates.js';

function board(extra: Record<string, number>): InvestigationBoard {
  const authority = new BoardAuthority();
  return new InvestigationBoard({ missionId: 'mission-1', scope: ['app.example.invalid'], authority, contentGate: allowAllGate(), ...extra });
}

describe('timeouts stay inside what setTimeout honours (Auditor r2 NIT-4)', () => {
  it('MAX_TIMER_MS is the 32-bit signed limit', () => {
    expect(MAX_TIMER_MS).toBe(2_147_483_647);
  });

  it('contentGateTimeoutMs above the limit is refused, the limit itself is allowed', () => {
    expect(() => board({ contentGateTimeoutMs: MAX_TIMER_MS + 1 })).toThrow(BoardError);
    expect(() => board({ contentGateTimeoutMs: 1e12 })).toThrow(/up to/);
    expect(() => board({ contentGateTimeoutMs: MAX_TIMER_MS })).not.toThrow();
  });

  it('approvalTimeoutMs above the limit is refused, the limit itself is allowed', () => {
    expect(() => board({ approvalTimeoutMs: MAX_TIMER_MS + 1 })).toThrow(BoardError);
    expect(() => board({ approvalTimeoutMs: MAX_TIMER_MS })).not.toThrow();
    const base = { scope: ['app.example.invalid'], hitl: undefined as never };
    expect(() => new ClaimGate({ ...base, approvalTimeoutMs: 2 ** 40 })).toThrow(RangeError);
    expect(() => new ClaimGate({ ...base, approvalTimeoutMs: MAX_TIMER_MS })).not.toThrow();
  });
});
