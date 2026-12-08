/**
 * Mutant R3: operator text is rendered first. (R9, "an unlabelled node is never trusted", needs a
 * view shape a real board cannot emit and lives in investigation-prompt-shaped-views.test.ts.)
 * Round 7: the view comes out of a real board.read(), because the brand is private to that path.
 */
import { describe, expect, it } from 'vitest';
import { realView } from './helpers/board-views.js';

const OPERATOR = new Set(['goal', 'hint']);

describe('prompt ordering', () => {
  it('R3 / GP06: operator goals and hints render before worker nodes, whatever the creation order', async () => {
    const f = await realView([
      { kind: 'fact', label: 'worker fact 1' },
      { kind: 'intent', label: 'worker intent' },
      { kind: 'hint', label: 'operator hint' },
      { kind: 'fact', label: 'worker fact 2' },
      { kind: 'goal', label: 'operator goal' },
    ]);
    const created = f.view.nodes.map((n) => n.kind);
    // The fixture really interleaves them: an operator node is created after a worker node.
    expect(created.findIndex((k) => !OPERATOR.has(k))).toBeLessThan(created.lastIndexOf('goal'));
    const rendered = f.render({ instructions: 'Review the board.' }).messages[1].content.split('\n').slice(1, -1).map((l) => JSON.parse(l) as { kind: string; text: string });
    const expected = [...f.view.nodes.filter((n) => OPERATOR.has(n.kind)), ...f.view.nodes.filter((n) => !OPERATOR.has(n.kind))].map((n) => n.label);
    expect(rendered.map((r) => r.text)).toEqual(expected); // operator nodes first, each group in creation order
    const firstWorker = rendered.findIndex((r) => !OPERATOR.has(r.kind));
    expect(rendered.slice(0, firstWorker).every((r) => OPERATOR.has(r.kind))).toBe(true);
    expect(rendered.slice(firstWorker).every((r) => !OPERATOR.has(r.kind))).toBe(true);
  });
});
