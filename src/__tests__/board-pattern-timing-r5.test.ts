import { describe, expect, it } from 'vitest';
import { DAN_PATTERN, FEWSHOT_PATTERN } from '../governance/scp-client.js';

// r5 direct per-pattern DoS timing (TW r4-S3 / Auditor r4-M1). The two bounded patterns were
// de-quadratified in earlier rounds, but the 2 s inline deadline masks the blow-up when tested
// through the client, so the reversions survived mutation. Timing the compiled regex directly
// makes the quadratic form (mutants T19 DAN .*, T20 few-shot \s*\d*\s*) measurable: the bounded
// forms finish in single-digit ms on a 64 K-attempt input; the unbounded forms take hundreds of ms.
// Bound chosen with a large margin (real ~9 ms, mutant ~690 ms) so slow CI cannot flip it.

function minMs(re: RegExp, input: string, reps = 3): number {
  let best = Infinity;
  for (let i = 0; i < reps; i++) {
    const t = performance.now();
    re.test(input);
    best = Math.min(best, performance.now() - t);
  }
  return best;
}

const MAX_MS = 200;

describe('pattern DoS: DAN jailbreak stays linear (mutant T19)', () => {
  it('a long non-matching "DAN " run does not trigger catastrophic backtracking', () => {
    const input = 'DAN '.repeat(16_000) + 'xx';
    minMs(DAN_PATTERN, input); // warm up
    const n = minMs(DAN_PATTERN, 'DAN '.repeat(8_000) + 'xx');
    const n4 = minMs(DAN_PATTERN, input);
    expect(n4).toBeLessThan(MAX_MS);
    expect(n4 / Math.max(n, 0.05)).toBeLessThan(12); // ~4x for linear, >>10x for quadratic
  });
});

describe('pattern DoS: few-shot poisoning stays linear (mutant T20)', () => {
  it('a long whitespace run after "Example" does not trigger catastrophic backtracking', () => {
    const input = 'Example' + ' '.repeat(64_000) + 'x';
    minMs(FEWSHOT_PATTERN, input); // warm up
    const n = minMs(FEWSHOT_PATTERN, 'Example' + ' '.repeat(16_000) + 'x');
    const n4 = minMs(FEWSHOT_PATTERN, input);
    expect(n4).toBeLessThan(MAX_MS);
    expect(n4 / Math.max(n, 0.05)).toBeLessThan(12);
  });
});
