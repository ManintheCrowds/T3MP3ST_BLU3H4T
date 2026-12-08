/**
 * URL policy (c), step 5: the docs state the measured numbers and the residual risks, tied to the
 * committed corpus and code so a claim cannot drift.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { PASS_SCHEMES, WEB_SCHEMES } from '../investigation/url-defang.js';
import { R6_CORPUS } from './board-exfil-r6-corpus.js';

const doc = readFileSync(join(__dirname, '../../docs/governance/board-scp-gate.md'), 'utf8');

describe('docs: URL policy (c)', () => {
  it('has the section and states the defang scheme it implements', () => {
    expect(doc).toContain('## URL policy (c) (Round 10)');
    expect(doc).toContain('hxxps[:]//c2[.]example[.]invalid/p.gif?d=1');
    expect(doc).toContain('**Scheme allowlist, not a denylist.**');
    expect([...WEB_SCHEMES]).toEqual(['http', 'https']);
    expect([...PASS_SCHEMES]).toEqual(['mailto', 'tel']);
  });

  it('quotes the corpus counts the regression gate measures', () => {
    const open = R6_CORPUS.filter((c) => c.open);
    const attacks = R6_CORPUS.filter((c) => c.exp === 'attack');
    const disarmed = attacks.filter((c) => !c.open).length;
    expect(doc).toContain(`**${R6_CORPUS.length - open.length} pass, ${open.length} \`it.fails\`**, from 213 / 248 before (c)`);
    expect(doc).toContain(`**${disarmed} / ${attacks.length} (97.4%) disarmed**`);
    const tw = attacks.filter((c) => c.id.startsWith('tw:'));
    const aud = attacks.filter((c) => c.id.startsWith('aud:'));
    expect(doc).toContain(`TW ${tw.filter((c) => !c.open).length} / ${tw.length}, Auditor ${aud.filter((c) => !c.open).length} / ${aud.length}`);
    expect(doc).toContain('prose 0 / 10');
  });

  it('states the benign cost honestly, including the hard-blocks (c) did not remove', () => {
    expect(doc).toContain('**54 of 69** only defanged');
    expect(doc).toContain('**9 still hard-blocked**');
    expect(doc).toContain('does **not** relax it');
  });

  it('lists every residual risk Andre asked to be stated', () => {
    for (const s of ['**Bare hostnames.**', '**Existing content is not rewritten.**', '**Non-board sinks.**', '`GET /api/findings` and the bounty formatter are not covered', '**No host exemptions.**', '**Benign `data:image` inline images** are defanged (2 of 69)', '**The payload stays readable.**', '**Oracle caveat.**']) {
      expect(doc, s).toContain(s);
    }
  });

  it('marks the pre-(c) coverage section as historical and no longer says the decision is pending', () => {
    expect(doc).toContain('*Historical: this is what the scanner rules alone stored, before URL policy (c).');
    expect(doc).not.toMatch(/until the URL-policy decision/);
    expect(doc).not.toMatch(/pending the URL policy/);
  });
});
