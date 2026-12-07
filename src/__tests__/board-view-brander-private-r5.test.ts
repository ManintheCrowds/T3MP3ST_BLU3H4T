import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';

// Auditor r4-L3: brandBoardView mints the trust brand that renderBoardPrompt requires, so if any
// module beyond board.ts could call it, a hand-built (forged) view could be branded and rendered.
// It is in-process only, but the brander must stay effectively private: the only production module
// that may reference brandBoardView is board.ts (the real read()/export() path); its definition
// lives in view-brand.ts. This guard fails if any other production file references it.
describe('Auditor r4-L3: the view brander is private to board.ts', () => {
  const SRC = join(__dirname, '..');
  const ALLOWED = new Set(['investigation/view-brand.ts', 'investigation/board.ts']);
  const BRANDER = /\bbrandBoardView\b/;

  function walk(dir: string, rel = ''): string[] {
    const out: string[] = [];
    for (const name of readdirSync(dir)) {
      const full = join(dir, name);
      const r = rel ? `${rel}/${name}` : name;
      if (statSync(full).isDirectory()) {
        if (name === '__tests__' || name === 'node_modules') continue;
        out.push(...walk(full, r));
      } else if (name.endsWith('.ts')) {
        out.push(r);
      }
    }
    return out;
  }

  it('no production module other than board.ts references brandBoardView', () => {
    const offenders = walk(SRC).filter(
      (f) => !ALLOWED.has(f) && BRANDER.test(readFileSync(join(SRC, f), 'utf8')),
    );
    expect(offenders, `brandBoardView must stay private to board.ts; offenders: ${offenders.join(', ')}`).toEqual([]);
  });

  it('consumers use only the read-only isBrandedBoardView check, not the brander', () => {
    // prompt.ts gates on isBrandedBoardView and must never import the brander.
    const prompt = readFileSync(join(SRC, 'investigation/prompt.ts'), 'utf8');
    expect(/\bisBrandedBoardView\b/.test(prompt)).toBe(true);
    expect(BRANDER.test(prompt)).toBe(false);
  });
});
