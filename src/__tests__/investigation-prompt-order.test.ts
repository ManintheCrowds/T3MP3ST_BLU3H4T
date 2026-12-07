/** Mutants R3 and R9: operator text is rendered first, and an unlabelled node is never trusted. */
import { describe, expect, it } from 'vitest';
import type { BoardView } from '../investigation/content-gate.js';
import { brandBoardView } from '../investigation/view-brand.js';
import { renderBoardPrompt } from '../investigation/prompt.js';

function records(prompt: ReturnType<typeof renderBoardPrompt>): Array<Record<string, unknown>> {
  return prompt.messages[1].content.split('\n').slice(1, -1).map((line) => JSON.parse(line));
}

const view = (nodes: Array<Record<string, unknown>>): BoardView => brandBoardView(({ missionId: 'mission-1', generatedAt: '2026-12-06T12:00:00.000Z', contentGate: 'configured', nodes, edges: [], anchors: [], intents: [] }) as unknown as BoardView);

describe('prompt ordering and defaults', () => {
  it('R3 / GP06: operator goals and hints render before worker nodes, whatever the creation order', () => {
    const nodes = [
      { id: 'f1', kind: 'fact', label: 'worker fact 1', origin: 'tool', taint: 'tainted' },
      { id: 'i1', kind: 'intent', label: 'worker intent', origin: 'llm_worker', taint: 'tainted' },
      { id: 'h1', kind: 'hint', label: 'operator hint', origin: 'operator_human', taint: 'trusted' },
      { id: 'f2', kind: 'fact', label: 'worker fact 2', origin: 'tool', taint: 'tainted' },
      { id: 'g1', kind: 'goal', label: 'operator goal', origin: 'operator_human', taint: 'trusted' },
    ];
    const kinds = records(renderBoardPrompt(view(nodes), { instructions: 'Review the board.' })).map((r) => r.kind);
    expect(kinds).toEqual(['hint', 'goal', 'fact', 'intent', 'fact']); // operator nodes first, each group in creation order
  });

  it('R9 / PV: a node with no taint label renders as tainted, and one with no origin as unlabelled', () => {
    const [rec] = records(renderBoardPrompt(view([{ id: 'f1', kind: 'fact', label: 'no labels at all' }]), { instructions: 'Review the board.' }));
    expect(rec.taint).toBe('tainted');
    expect(rec.origin).toBe('unlabelled');
    expect(rec.trust).toBe('untrusted_data');
  });
});
