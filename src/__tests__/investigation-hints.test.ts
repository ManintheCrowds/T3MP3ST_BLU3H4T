import { describe, expect, it } from 'vitest';
import { InvestigationGraph, MAX_HINT_LENGTH } from '../investigation/index.js';

describe('investigation hint nodes', () => {
  it('records a hint with creator, text and time', () => {
    const graph = new InvestigationGraph([]);
    const hint = graph.addHint({ creator: 'operator-a', text: 'check the auth logs first', createdAt: '2026-12-06T12:00:00.000Z' });
    expect(hint).toMatchObject({ kind: 'hint', creator: 'operator-a', label: 'check the auth logs first', createdAt: '2026-12-06T12:00:00.000Z' });
    expect(graph.listHints()).toHaveLength(1);
  });

  it('stamps a creation time when none is given', () => {
    const graph = new InvestigationGraph([]);
    const hint = graph.addHint({ creator: 'operator-a', text: 'look at the proxy' });
    expect(Number.isNaN(Date.parse(hint.createdAt ?? ''))).toBe(false);
  });

  it('links a hint to the node it is about with an informs edge', () => {
    const graph = new InvestigationGraph([]);
    const intent = graph.addNode('intent');
    const hint = graph.addHint({ creator: 'operator-a', text: 'this is a false positive', about: intent.id });
    expect(graph.listEdges()).toEqual([{ from: hint.id, to: intent.id, kind: 'informs' }]);
  });

  it('rejects a hint about an unknown node and stores nothing', () => {
    const graph = new InvestigationGraph([]);
    expect(() => graph.addHint({ creator: 'operator-a', text: 'x marks it', about: 'missing' })).toThrow(/hint target/);
    expect(graph.listHints()).toHaveLength(0);
    expect(graph.listEdges()).toHaveLength(0);
  });

  it('rejects a hint about another hint', () => {
    const graph = new InvestigationGraph([]);
    const first = graph.addHint({ creator: 'operator-a', text: 'first' });
    expect(() => graph.addHint({ creator: 'operator-a', text: 'second', about: first.id })).toThrow(/hint target/);
  });

  it('requires a creator and non-empty bounded text', () => {
    const graph = new InvestigationGraph([]);
    expect(() => graph.addHint({ creator: ' ', text: 'x' })).toThrow(/creator/);
    expect(() => graph.addHint({ creator: 'operator-a', text: '   ' })).toThrow(/text/);
    expect(() => graph.addHint({ creator: 'operator-a', text: 'a'.repeat(MAX_HINT_LENGTH + 1) })).toThrow(/too long/);
    expect(graph.listHints()).toHaveLength(0);
  });

  it('refuses hint nodes through addNode so every hint has a creator', () => {
    const graph = new InvestigationGraph([]);
    expect(() => graph.addNode('hint')).toThrow(/addHint/);
  });

  it('only lets a hint be the source of an informs edge', () => {
    const graph = new InvestigationGraph([]);
    const goal = graph.addNode('goal');
    const intent = graph.addNode('intent');
    expect(() => graph.link(goal.id, intent.id, 'informs')).toThrow(/illegal/);
  });

  it('does not anchor a hint to an asset', () => {
    const graph = new InvestigationGraph(['asset-1']);
    const hint = graph.addHint({ creator: 'operator-a', text: 'note' });
    expect(() => graph.anchor(hint.id, 'asset-1')).toThrow(/anchor/);
  });

  it('restores a saved node with its id and refuses duplicates', () => {
    const graph = new InvestigationGraph([]);
    const restored = graph.restoreNode({ id: 'node-1', kind: 'fact', label: 'port closed' });
    expect(graph.getNode('node-1')).toEqual(restored);
    expect(() => graph.restoreNode({ id: 'node-1', kind: 'fact' })).toThrow(/duplicate/);
    expect(() => graph.restoreNode({ id: 'node-2', kind: 'hint' })).toThrow(/hint needs/);
  });
});
