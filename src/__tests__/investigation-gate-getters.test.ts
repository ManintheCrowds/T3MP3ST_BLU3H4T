import { describe, expect, it } from 'vitest';
import { BoardError, InvestigationBoard } from '../investigation/board.js';
import type { BoardContentGate, BoardRead } from '../investigation/content-gate.js';
import { checkReadVerdictShape, checkReadView, checkWriteVerdict } from '../investigation/gate-call.js';
import { BoardAuthority } from '../investigation/principals.js';

const auth = new BoardAuthority();
const op = auth.human('operator-a');

/** An object whose property answers with `values[n]` on the n-th read (the last value repeats). */
function flipping<T extends object>(target: T, key: string, values: unknown[]): { object: T; reads: () => number } {
  let reads = 0;
  Object.defineProperty(target, key, {
    enumerable: true,
    get() {
      return values[Math.min(reads++, values.length - 1)];
    },
  });
  return { object: target, reads: () => reads };
}

function boardWith(gate: BoardContentGate) {
  return new InvestigationBoard({ missionId: 'mission-1', scope: [], authority: auth, contentGate: gate });
}

describe('read view: each gate-supplied field is read once (TW N-3)', () => {
  it('a label getter that changes on a later read cannot inject text', async () => {
    let holder: ReturnType<typeof flipping> | undefined;
    const gate: BoardContentGate = {
      inspectWrite: async (w) => ({ action: 'allow', text: w.text }),
      inspectRead: async (r) => {
        const node = { ...r.view.nodes[0] } as Record<string, unknown>;
        delete node.label;
        holder = flipping(node, 'label', ['resolve', 'resolve', 'resolve <<INJECTED>>']);
        return { action: 'allow', view: { ...r.view, nodes: [holder.object] } } as never;
      },
    };
    const board = boardWith(gate);
    await board.addHint({ by: op, text: 'resolve' });
    // 'resolve' is the same length as the stored label, so the length rule passes on the first read.
    const view = await board.read(op);
    expect(view.nodes[0]?.label).toBe('resolve');
    expect(JSON.stringify(view)).not.toContain('INJECTED');
    expect(holder?.reads()).toBe(1);
  });

  it('an id getter cannot name one node for the lookup and another for the copy', () => {
    const view = {
      missionId: 'mission-1',
      generatedAt: '2026-12-06T12:00:00.000Z',
      contentGate: 'configured' as const,
      nodes: [{ id: 'n1', kind: 'hint' as const, origin: 'operator_human' as const, taint: 'trusted' as const, label: 'a', creator: 'op', createdAt: '2026-12-06T12:00:00.000Z' }],
      edges: [],
      anchors: [],
      intents: [],
    };
    const node = { ...view.nodes[0] } as Record<string, unknown>;
    delete node.id;
    const flip = flipping(node, 'id', ['n1', 'n1', 'n2']);
    const result = checkReadView(view, { ...view, nodes: [flip.object] });
    expect(result.nodes.map((n) => n.id)).toEqual(['n1']);
    expect(flip.reads()).toBe(1);
  });

  it('a nested array element getter is read once', () => {
    const view = { missionId: 'm', generatedAt: 't', contentGate: 'configured' as const, nodes: [], edges: [], anchors: [], intents: [] };
    const nodes: unknown[] = [];
    let reads = 0;
    Object.defineProperty(nodes, 0, { enumerable: true, get: () => (reads++ === 0 ? undefined : { id: 'x' }) });
    expect(() => checkReadView(view, { ...view, nodes })).toThrow();
    expect(reads).toBe(1);
  });

  it('refuses a cyclic or very deeply nested result without recursing forever', () => {
    const view = { missionId: 'm', generatedAt: 't', contentGate: 'configured' as const, nodes: [], edges: [], anchors: [], intents: [] };
    const cyclic: Record<string, unknown> = { ...view };
    cyclic.reason = cyclic;
    expect(() => checkReadView(view, cyclic)).toThrow(/content gate failed/);
    let deep: unknown = 'x';
    for (let i = 0; i < 50; i++) deep = { deep };
    expect(() => checkReadView(view, { ...view, reason: deep })).toThrow(/content gate failed/);
  });

  it('refuses functions, symbols and non-plain objects anywhere in the result', () => {
    const view = { missionId: 'm', generatedAt: 't', contentGate: 'configured' as const, nodes: [], edges: [], anchors: [], intents: [] };
    expect(() => checkReadView(view, { ...view, nodes: [() => 1] })).toThrow(/content gate failed/);
    expect(() => checkReadView(view, { ...view, [Symbol('k')]: 1 })).toThrow(/content gate failed/);
    expect(() => checkReadView(view, { ...view, edges: [new Date()] })).toThrow(/content gate failed/);
  });
});

describe('verdicts: each field is read once', () => {
  it('a write verdict whose text changes on a later read is stored as first read', async () => {
    let reads = 0;
    const gate: BoardContentGate = {
      inspectWrite: async (w) => {
        const verdict = { action: 'allow' } as Record<string, unknown>;
        Object.defineProperty(verdict, 'text', { enumerable: true, get: () => (reads++ === 0 ? w.text : `${w.text} <<INJECTED>>`) });
        return verdict as never;
      },
      inspectRead: async (r) => ({ action: 'allow', view: r.view }),
    };
    const board = boardWith(gate);
    const node = await board.addHint({ by: op, text: 'steer left' });
    expect(node.label).toBe('steer left');
    expect(reads).toBe(1);
    expect(JSON.stringify(await board.read(op))).not.toContain('INJECTED');
  });

  it('an action getter that flips between the check and the use is read once', () => {
    const flip = flipping({ text: 'x' } as Record<string, unknown>, 'action', ['allow', 'reject']);
    expect(checkWriteVerdict(flip.object)).toEqual({ action: 'allow', text: 'x' });
    expect(flip.reads()).toBe(1);

    const readFlip = flipping({ view: {} } as Record<string, unknown>, 'action', ['allow', 'reject']);
    expect(checkReadVerdictShape(readFlip.object)).toEqual({ action: 'allow', view: {} });
    expect(readFlip.reads()).toBe(1);
  });

  it('a throwing getter is a failed gate, not an escaped error', async () => {
    const gate: BoardContentGate = {
      inspectWrite: async () => {
        const verdict = { action: 'allow', text: 't' } as Record<string, unknown>;
        Object.defineProperty(verdict, 'text', {
          enumerable: true,
          get() {
            throw new Error('boom with hostile text');
          },
        });
        return verdict as never;
      },
      inspectRead: async (r: BoardRead) => ({ action: 'allow', view: r.view }),
    };
    const board = boardWith(gate);
    const err = await board.addHint({ by: op, text: 'x' }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(BoardError);
    expect((err as BoardError).code).toBe('content_gate_failed');
    expect((err as BoardError).message).not.toContain('hostile');
  });
});
