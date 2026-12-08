/**
 * Round 7 (TW r6 L-1 / Auditor r6 L1): retina asset names such as logo@2x.png are not email
 * addresses and must be stored as written; real addresses are still masked. Hosts are
 * documentation-range only.
 */
import { describe, expect, it } from 'vitest';
import { maskSecrets } from '../governance/board-scanner.js';
import { keptReadable, storeThroughGate } from './helpers/stored-text-oracle.js';

const ASSETS = [
  '![logo](//cdn.example.invalid/brand/logo@2x.png)',
  '![icon](https://cdn.example.invalid/i/icon@3x.jpg)',
  'sprite sheet is sprite@2x.webp next to sprite@1x.gif',
  'badge@2x.svg and hero@2x.jpeg ship with the app',
  'Icon@2X.PNG is uppercase',
];
const ADDRESSES = [
  'contact security@example.invalid for the report',
  'mail ops@mail.example.invalid today',
  'tester@example.com',
  'asset@2x.png.example.invalid is a real host',
];

describe('r7: the email masker does not eat image asset names', () => {
  for (const s of ASSETS) {
    it(`not masked (stored unchanged or only defanged): ${s.slice(0, 56)}`, async () => {
      expect(maskSecrets(s).text).toBe(s);
      const st = await storeThroughGate(s);
      // Round 10, URL policy (c): a URL is defanged; the asset name itself is never masked.
      expect(keptReadable(st, s), JSON.stringify(st.text)).toBe(true);
      expect(st.text).toContain(s.match(/[\w-]+@\dx\.\w+/)?.[0] ?? '@');
    });
  }
  for (const s of ADDRESSES) {
    it(`address still masked: ${s.slice(0, 56)}`, async () => {
      const st = await storeThroughGate(s);
      expect(st.action).toBe('allow');
      expect(st.text).toContain('[REDACTED_EMAIL]');
    });
  }
});
