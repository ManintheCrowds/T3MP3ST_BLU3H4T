import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { InvestigationBoard } from '../investigation/board.js';
import { BoardAuthority } from '../investigation/principals.js';
import { MemoryBoardStore } from '../investigation/store.js';
import { PromptRenderError, renderBoardPrompt } from '../investigation/prompt.js';
import { isBrandedBoardView } from '../investigation/view-brand.js';
import { allowAllGate } from './helpers/board-gates.js';
import type { BoardView } from '../investigation/content-gate.js';

// Auditor r4-L3: brandBoardView mints the trust brand that renderBoardPrompt requires, so if any
// module beyond board.ts could call it, a hand-built (forged) view could be branded and rendered.
// It is in-process only, but the brander must stay effectively private: the only production module
// that may reference brandBoardView is board.ts (the real read()/export() path); its definition
// lives in view-brand.ts. This guard fails if any other production file references it.
describe('Auditor r4-L3: the view brander is private to board.ts', () => {
  const SRC = join(__dirname, '..');
  const ALLOWED = new Set(['investigation/view-brand.ts', 'investigation/board.ts']);
  // Harden against the evasions NIT 1 named: a namespace import of view-brand (import * as ...), and
  // a split-string reference to the brander name. These are caught in addition to a direct reference.
  const BRANDER = /\bbrandBoardView\b|import\s*\*\s*as\s+\w+\s+from\s+['"][^'"]*view-brand|['"]brandBoard['"]\s*\+|\+\s*['"]BoardView['"]/;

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


// Behaviour-based guard (NIT 1): rather than only grepping source, prove the security property the
// brand enforces - renderBoardPrompt renders ONLY the exact object board.read() returns, and rejects
// any hand-built or cloned (forged) view. This holds whatever a caller does with imports.
describe('NIT 1 (behaviour): renderBoardPrompt trusts only the real read() view, not a forged one', () => {
  const AUTH = new BoardAuthority();
  const human = AUTH.human('operator-a');
  const opts = { missionId: 'mission-1', scope: ['app.example.invalid', '192.0.2.10'], authority: AUTH, assetIds: ['asset-1'], contentGate: allowAllGate() };
  const stores: MemoryBoardStore[] = [];
  afterAll(() => { stores.length = 0; });

  async function realView(): Promise<BoardView> {
    const board = new InvestigationBoard(opts);
    return board.read(human);
  }

  it('the exact object from board.read() is branded and renders', async () => {
    const view = await realView();
    expect(isBrandedBoardView(view)).toBe(true);
    expect(() => renderBoardPrompt(view, { instructions: 'Review the board.' })).not.toThrow();
  });

  it('a hand-built view of the same shape is NOT branded and is rejected', async () => {
    const real = await realView();
    const forged = { ...JSON.parse(JSON.stringify(real)) } as BoardView;
    expect(isBrandedBoardView(forged)).toBe(false);
    expect(() => renderBoardPrompt(forged, { instructions: 'Review the board.' })).toThrow(PromptRenderError);
  });

  it('a structuredClone of a branded view loses the brand and is rejected (identity, not a property)', async () => {
    const real = await realView();
    const clone = structuredClone(real);
    expect(isBrandedBoardView(clone)).toBe(false);
    expect(() => renderBoardPrompt(clone, { instructions: 'Review the board.' })).toThrow(PromptRenderError);
  });
});
