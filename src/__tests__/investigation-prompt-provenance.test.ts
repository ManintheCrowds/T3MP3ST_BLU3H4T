/**
 * Auditor r2-L3: operator provenance is consistent. A real board renders its goal and hint as operator
 * nodes and its facts as tainted worker data. The forged-provenance REJECTIONS need a view a real board
 * cannot emit and live in investigation-prompt-shaped-views.test.ts.
 */
import { describe, expect, it } from 'vitest';
import { realView } from './helpers/board-views.js';

describe('view provenance consistency (Auditor r2-L3)', () => {
  it('a real board view carries operator_human/trusted only on its operator goal and hint', async () => {
    const f = await realView([{ kind: 'goal', label: 'operator goal' }, { kind: 'hint', label: 'operator hint' }, { kind: 'fact', label: 'worker fact' }]);
    const prompt = f.render({ instructions: 'Review.' });
    const items = prompt.messages[1].content.split('\n').slice(1, -1).map((l) => JSON.parse(l) as { kind: string; origin: string; taint: string });
    for (const item of items) {
      if (item.kind === 'goal' || item.kind === 'hint') expect(item).toMatchObject({ origin: 'operator_human', taint: 'trusted' });
      else expect(item).toMatchObject({ taint: 'tainted' });
      if (item.kind === 'fact' || item.kind === 'intent') expect(item.origin).not.toBe('operator_human');
    }
    expect(items.some((i) => i.kind === 'fact')).toBe(true);
  });
});
