/**
 * Round 7 (TW r6 / Auditor r6 L2): the docs state measured coverage, and the numbers they quote are
 * tied to the committed corpus, so a doc claim cannot drift from what the gate measures.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { R6_CORPUS } from './board-exfil-r6-corpus.js';

const doc = readFileSync(join(__dirname, '../../docs/governance/board-scp-gate.md'), 'utf8');
const scanner = readFileSync(join(__dirname, '../governance/board-scanner.ts'), 'utf8');

describe('docs quote measured coverage', () => {
  it('the gate paragraph quotes the real passing and it.fails counts of the reviewer corpus', () => {
    const open = R6_CORPUS.filter((c) => c.open).length;
    const pass = R6_CORPUS.length - open;
    expect(doc).toContain(`**${pass} pass, ${open} are \`it.fails\`**`);
    expect(doc).toContain(`TW 371, Auditor 90`);
    expect(R6_CORPUS.filter((c) => c.id.startsWith('tw:')).length).toBe(371);
    expect(R6_CORPUS.filter((c) => c.id.startsWith('aud:')).length).toBe(90);
  });

  it('the unmeasured "12/12 neutralised" held-out claim is gone (only the withdrawal remains)', () => {
    expect(doc).not.toMatch(/attack 12\/12 neutralised/);
    expect(doc).toContain('withdrawn');
  });

  it('states fresh recall honestly: TW 118/342 and Auditor 14/50', () => {
    expect(doc).toContain('118 / 342 neutralised (34.5%)');
    expect(doc).toContain('14 / 50 (28%)');
    expect(doc).toContain('prose 0 / 10');
    // The tw attacks: 342, of which the corpus lists the currently-open ones.
    expect(R6_CORPUS.filter((c) => c.id.startsWith('tw:') && c.exp === 'attack').length).toBe(342);
  });

  it('the deadline is described as about 2 s plus one work window, not exactly 2 s', () => {
    expect(doc).toContain('about 2 s plus one work window');
    expect(doc).not.toMatch(/shares \*\*one\*\* 2 s wall-clock deadline/);
  });

  it('percent-encoding is claimed only for contiguous %XX runs, and a document id is not "masked"', () => {
    expect(doc).toContain('fully contiguous `%XX` run');
    expect(doc).toContain('are **not** masked');
    expect(doc).not.toMatch(/opaque\s+document id \(Google Docs\/Sheets\) is masked/);
  });

  it('discloses that 317f3c5 added uppercase <IMG> masker coverage (TW r8 LOW-3 / Auditor r8 NIT1)', () => {
    expect(doc).toContain('## Round 8 change notes');
    expect(doc).toContain('317f3c5');
    expect(doc).toContain('14 more attacks');
    expect(doc).toContain('r7:BN58');
    expect(doc).toContain('r8:BN05');
    expect(doc).toContain('MD_IMG_TAG_ANY_CASE');
  });

  it('describes the CAPS-filename false positive as a class, not a corpus count (TW r8 SHOULD-1 / Auditor r8 L2)', () => {
    expect(doc).toContain('14 of 332');
    expect(doc).toContain('ALL_ABOUT_NOTES.txt');
    expect(doc).toContain('EXPORT_ALL_FINDINGS.pdf');
    expect(doc).toContain('path segment of two or more ALL-CAPS board-noun or marker words');
    expect(doc).toContain('192 lowercase-carrier cases, 186');
    expect(doc).toContain('7 distinct');
    expect(doc).not.toMatch(/allow-neutralized/);
    expect(doc).not.toMatch(/so the 7 two-word CAPS documentation filenames hard-block again/);
  });

  it('the scanner comment names the four contexts instead of claiming "any" external-URL position', () => {
    expect(scanner).not.toMatch(/in ANY external-URL position/);
    expect(scanner).toContain('FOUR contexts');
    expect(scanner).toContain('NOT covered');
  });
});
