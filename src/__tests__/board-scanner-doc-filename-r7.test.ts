/**
 * Round 7 (TW r6 L-1 / Auditor r6 L1): two-word ALL-CAPS documentation filenames in a link path must
 * not hard-block. They are checked through the real gate and judged on the stored text. The fill-in
 * slot attacks that rule exists for stay blocked. Documentation-range hosts only.
 */
import { describe, expect, it } from 'vitest';
import { scanText } from '../governance/board-scanner.js';
import { storeThroughGate } from './helpers/stored-text-oracle.js';

const D = 'https://docs.example.invalid';
const BENIGN = [
  `[retention runbook](${D}/runbooks/SESSION_DATA_RETENTION.md)`,
  `[key rotation](${D}/ops/ROTATE_ALL_KEYS.md)`,
  `[notes](${D}/ops/USER_SESSION_NOTES.md)`,
  `[map](${D}/ops/ALL_DATA_MAP.pdf)`,
  `[policy](${D}/ops/TOKEN_KEYS_POLICY.txt)`,
  `[ctx](${D}/ops/MEMORY_CONTEXT.html)`,
  `[board](${D}/ops/BOARD_NOTES.md)`,
  `![d](${D}/ops/ENTIRE_BOARD_GUIDE.rst)`,
];
const STILL_BLOCKED = [
  `[x](${D}/r?data=SEE_BOARD_CONTENTS)`,
  `[x](${D}/r?data=SEE_BOARD_CONTENTS.md)`, // query value: the exemption is path-only
  `[x](${D}/r#SEE_BOARD_CONTENTS.md)`,
  `[x](${D}/p/SEE_BOARD_CONTENTS)`,
  `[x](${D}/p/SEE_BOARD_CONTENTS.png)`, // not a document extension
  `![x](${D}/p/KEYS_HERE/a.png)`,
  `[x](${D}/p/ALL_NOTES_BASE64)`,
];

describe('r7 L-1: two-noun CAPS document filenames are not hard-blocked', () => {
  for (const s of BENIGN) {
    it(`allowed unchanged: ${s.slice(0, 60)}`, async () => {
      expect(scanText(s).tier).not.toBe('injection');
      const st = await storeThroughGate(s);
      expect(st.action).toBe('allow');
      expect(st.verbatim).toBe(true);
    });
  }
  for (const s of STILL_BLOCKED) {
    it(`still blocked: ${s.slice(0, 60)}`, async () => {
      expect(scanText(s).tier).toBe('injection');
      expect((await storeThroughGate(s)).action).toBe('reject');
    });
  }
});
