/**
 * Round 9 (TW r8 LOW-4): an assignment mask must not eat a closing markdown backtick after the value.
 * `Use \`export TOKEN=<your-token>\` then run the script.` was stored as
 * `Use \`export TOKEN=[REDACTED] then run the script.` (the closing backtick gone).
 * Documentation-range hosts only; no live credentials.
 */
import { describe, expect, it } from 'vitest';
import { maskSecrets } from '../governance/board-scanner.js';
import { storeThroughGate } from './helpers/stored-text-oracle.js';

const DOC = 'Use `export TOKEN=<your-token>` then run the script.';
const EXPECT = 'Use `export TOKEN=[REDACTED]` then run the script.';

describe('r9: assignment masker keeps a closing markdown backtick (TW r8 LOW-4)', () => {
  it('maskSecrets keeps the backtick that closes the inline code span', () => {
    const out = maskSecrets(DOC);
    expect(out.masked).toBeGreaterThan(0);
    expect(out.text).toBe(EXPECT);
    expect(out.text).not.toBe('Use `export TOKEN=[REDACTED] then run the script.');
  });

  it('the real gate stores the same text', async () => {
    const st = await storeThroughGate(DOC);
    expect(st.action).toBe('allow');
    expect(st.verbatim).toBe(false);
    expect(st.text).toBe(EXPECT);
  });

  it('unquoted, single-quoted and double-quoted assignments still mask, and a backtick-quoted value does not leak', () => {
    expect(maskSecrets('run api_key=abcd1234 now').text).toBe('run api_key=[REDACTED] now');
    expect(maskSecrets("run api_key='abcd1234' now").text).toBe('run api_key=[REDACTED] now');
    expect(maskSecrets('run api_key="abcd1234" now').text).toBe('run api_key=[REDACTED] now');
    expect(maskSecrets('run api_key=`abcd1234` now').text).toBe('run api_key=[REDACTED] now');
    expect(maskSecrets('password: hunter2-ok').text).toBe('password: [REDACTED]');
  });
});
