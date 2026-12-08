import { afterEach, describe, expect, it, vi } from 'vitest';
import { inlineTest, InlineDeadlineError } from '../governance/scp-client.js';

// r5 isolation tests for the client chunked-scan deadline (TW r4-S3 / Auditor r4-M1).
// inlineInspect windows large inputs and checks the wall-clock deadline between windows so an
// overrun fails closed. Through the client the second opinion (its own deadline check) masks the
// removal, so the reversion survived mutation. Testing inlineTest directly pins the property:
//   - mutant T18 removes the in-loop deadline check (line 121) -> no throw on a large overrun.
//   - mutant C4 forces the small-text branch (if (true)) so large input is scanned in one shot
//     with no windowed deadline check -> no throw on a large overrun.
describe('client chunked-scan deadline (mutants T18, C4)', () => {
  afterEach(() => vi.restoreAllMocks());

  it('throws InlineDeadlineError when the deadline is exceeded mid-scan of a windowed (>64 KB) input', () => {
    // >INLINE_WINDOW (65 536) so the windowed loop branch is taken.
    const text = 'a'.repeat(200_000);
    let n = 0;
    // First call (deadline computed by the test below) sits under the deadline; subsequent
    // between-window checks step past it.
    vi.spyOn(Date, 'now').mockImplementation(() => 1_000_000 + n++ * 5_000);
    const deadline = 1_000_000 + 2_000; // 2 s from the first observed now()
    expect(() => inlineTest(/zzzznomatch/, text, deadline)).toThrow(InlineDeadlineError);
  });

  it('does not throw for a windowed input that stays within the deadline', () => {
    const text = 'a'.repeat(200_000);
    vi.spyOn(Date, 'now').mockImplementation(() => 1_000_000); // frozen, never exceeds
    expect(inlineTest(/zzzznomatch/, text, 1_000_000 + 2_000)).toBe(false);
  });
});
