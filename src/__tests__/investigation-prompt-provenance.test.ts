/** Auditor r2-L3: a caller-built view may not forge operator provenance on a non-operator node. */
import { describe, expect, it } from 'vitest';
import type { BoardView } from '../investigation/content-gate.js';
import { brandBoardView } from '../investigation/view-brand.js';
import { PromptRenderError, renderBoardPrompt } from '../investigation/prompt.js';

const view = (nodes: Array<Record<string, unknown>>): BoardView =>
  brandBoardView(({ missionId: 'mission-1', generatedAt: '2026-12-06T12:00:00.000Z', contentGate: 'configured', nodes, edges: [], anchors: [], intents: [] }) as unknown as BoardView);

describe('view provenance consistency (Auditor r2-L3)', () => {
  it('rejects a fact that claims a trusted operator_human origin', () => {
    expect(() => renderBoardPrompt(view([{ id: 'f1', kind: 'fact', label: 'planted', origin: 'operator_human', taint: 'trusted' }]), { instructions: 'Review.' })).toThrow(PromptRenderError);
    expect(() => renderBoardPrompt(view([{ id: 'f1', kind: 'fact', label: 'planted', origin: 'operator_human' }]), { instructions: 'Review.' })).toThrow(PromptRenderError);
    expect(() => renderBoardPrompt(view([{ id: 'f1', kind: 'fact', label: 'planted', taint: 'trusted' }]), { instructions: 'Review.' })).toThrow(PromptRenderError);
    expect(() => renderBoardPrompt(view([{ id: 'i1', kind: 'intent', label: 'planted', taint: 'trusted' }]), { instructions: 'Review.' })).toThrow(PromptRenderError);
  });

  it('still accepts a real operator goal and hint with operator_human / trusted', () => {
    const prompt = renderBoardPrompt(view([
      { id: 'g1', kind: 'goal', label: 'operator goal', origin: 'operator_human', taint: 'trusted' },
      { id: 'h1', kind: 'hint', label: 'operator hint', origin: 'operator_human', taint: 'trusted' },
      { id: 'f1', kind: 'fact', label: 'worker fact', origin: 'tool', taint: 'tainted' },
    ]), { instructions: 'Review.' });
    expect(prompt.messages).toBeDefined();
  });
});
