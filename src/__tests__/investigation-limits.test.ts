import { describe, expect, it } from 'vitest';
import { InvestigationBoard, type BoardOptions } from '../investigation/board.js';
import type { BoardContentGate, BoardRead } from '../investigation/content-gate.js';
import { applyReadBudget } from '../investigation/limits.js';
import { BoardAuthority } from '../investigation/principals.js';
import { allowAllGate } from './helpers/board-gates.js';

function setup(extra: Partial<BoardOptions> = {}) {
  let now = Date.parse('2026-12-06T12:00:00.000Z');
  const auth = new BoardAuthority();
  const op = auth.human('operator-a');
  const op2 = auth.human('operator-b');
  const board = new InvestigationBoard({ missionId: 'mission-1', scope: ['app.example.invalid'], authority: auth, contentGate: allowAllGate(), clock: () => now, ...extra });
  return { board, auth, op, op2, advance: (ms: number) => (now += ms) };
}

describe('board size caps', () => {
  it('refuses nodes past maxNodes with limit_reached and journals nothing', async () => {
    const { board, op } = setup({ limits: { maxNodes: 2 } });
    await board.addHint({ by: op, text: 'one' });
    await board.addHint({ by: op, text: 'two' });
    await expect(board.addHint({ by: op, text: 'three' })).rejects.toMatchObject({ code: 'limit_reached' });
    expect(board.events()).toHaveLength(2);
  });

  it('refuses text past maxTextBytes, counting UTF-8 bytes', async () => {
    const { board, op } = setup({ limits: { maxTextBytes: 10 } });
    await board.addHint({ by: op, text: '\u00e9\u00e9\u00e9' }); // 6 bytes
    await expect(board.addHint({ by: op, text: 'abcde' })).rejects.toMatchObject({ code: 'limit_reached' });
    await board.addHint({ by: op, text: 'abcd' });
  });

  it('rejects malformed limits', () => {
    expect(() => setup({ limits: { maxNodes: 0 } })).toThrow();
    expect(() => setup({ limits: { windowMs: 1.5 } })).toThrow();
    expect(() => setup({ readBudget: { maxNodes: 5, trustedSlots: 6 } })).toThrow();
  });
});

describe('per-principal write rate', () => {
  it('limits each principal separately within the window', async () => {
    const { board, op, op2, advance } = setup({ limits: { writesPerWindow: 2, windowMs: 1_000 } });
    await board.addHint({ by: op, text: '1' });
    await board.addHint({ by: op, text: '2' });
    await expect(board.addHint({ by: op, text: '3' })).rejects.toMatchObject({ code: 'limit_reached' });
    await board.addHint({ by: op2, text: 'other principal' });
    advance(1_000);
    await board.addHint({ by: op, text: 'after the window' });
  });

  it('a rate-limited write never reaches the content gate', async () => {
    let calls = 0;
    const gate: BoardContentGate = {
      async inspectWrite(w) {
        calls++;
        return { action: 'allow', text: w.text };
      },
      async inspectRead(r) {
        return { action: 'allow', view: r.view };
      },
    };
    const { board, op } = setup({ contentGate: gate, limits: { writesPerWindow: 1 } });
    await board.addHint({ by: op, text: '1' });
    await expect(board.addHint({ by: op, text: '2' })).rejects.toMatchObject({ code: 'limit_reached' });
    expect(calls).toBe(1);
  });
});

describe('read render budget', () => {
  it('keeps trusted nodes in reserved slots when workers flood the board', async () => {
    const { board, auth, op } = setup({ readBudget: { maxNodes: 4, trustedSlots: 2 }, limits: { writesPerWindow: 1_000 } });
    const w = auth.worker('worker-a');
    const goal = await board.addGoal({ by: op, text: 'human goal' });
    await board.addHint({ by: op, text: 'human hint', about: goal.id });
    await board.acquireReason(w);
    for (let i = 0; i < 6; i++) {
      await board.proposeIntent({ by: w, text: `worker intent ${i}`, target: 'app.example.invalid', tool: 'dns_lookup', from: [goal.id] });
    }
    const view = await board.read(op);
    expect(view.nodes).toHaveLength(4);
    expect(view.omittedNodes).toBe(4);
    expect(view.nodes.filter((n) => n.taint === 'trusted').map((n) => n.label)).toEqual(['human goal', 'human hint']);
    expect(view.nodes.filter((n) => n.taint === 'tainted').map((n) => n.label)).toEqual(['worker intent 4', 'worker intent 5']);
    const ids = new Set(view.nodes.map((n) => n.id));
    expect(view.edges.every((e) => ids.has(e.from) && ids.has(e.to))).toBe(true);
  });

  it('leaves a view within budget untouched', () => {
    const view = { missionId: 'm', generatedAt: 'x', contentGate: 'configured' as const, nodes: [], edges: [], anchors: [], intents: [] };
    expect(applyReadBudget(view, { maxNodes: 1, trustedSlots: 0 })).toEqual({ view, omitted: 0 });
  });

  it('a gate cannot change omittedNodes', async () => {
    const gate: BoardContentGate = {
      async inspectWrite(w) {
        return { action: 'allow', text: w.text };
      },
      async inspectRead(r) {
        return { action: 'allow', view: { ...r.view, omittedNodes: 0 } };
      },
    };
    const { board, op } = setup({ contentGate: gate, readBudget: { maxNodes: 1, trustedSlots: 0 } });
    await board.addHint({ by: op, text: 'a' });
    await board.addHint({ by: op, text: 'b' });
    await expect(board.read(op)).rejects.toMatchObject({ code: 'content_gate_failed' });
  });
});

describe('optional read-verdict cache', () => {
  function cachingGate(policyVersion?: string) {
    const reads: BoardRead[] = [];
    const gate: BoardContentGate & { policyVersion?: string } = {
      policyVersion,
      async inspectWrite(w) {
        return { action: 'allow', text: w.text };
      },
      async inspectRead(r) {
        reads.push(r);
        return { action: 'allow', view: r.view };
      },
    };
    return { gate, reads };
  }

  it('reuses a verdict for the same view, reader and policy version only', async () => {
    const { gate, reads } = cachingGate('policy-1');
    const { board, op, op2, advance } = setup({ contentGate: gate });
    await board.addHint({ by: op, text: 'a' });
    const first = await board.read(op);
    advance(10);
    const second = await board.read(op);
    expect(reads).toHaveLength(1);
    expect(second.generatedAt).not.toBe(first.generatedAt);
    expect(second.nodes).toEqual(first.nodes);
    expect(Object.isFrozen(second.nodes[0])).toBe(true);
    await board.read(op2);
    expect(reads).toHaveLength(2);
    await board.addHint({ by: op, text: 'b' });
    await board.read(op);
    expect(reads).toHaveLength(3);
  });

  it('is off without a policy version', async () => {
    const { gate, reads } = cachingGate();
    const { board, op } = setup({ contentGate: gate });
    await board.read(op);
    await board.read(op);
    expect(reads).toHaveLength(2);
  });
});
