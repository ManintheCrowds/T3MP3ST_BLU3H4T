import { describe, expect, it } from 'vitest';
import { BoardError, InvestigationBoard } from '../investigation/board.js';
import { UNSAFE_NO_CONTENT_GATE, type BoardContentGate, type BoardWrite } from '../investigation/content-gate.js';
import { BoardAuthority, PrincipalError, type Principal } from '../investigation/principals.js';
import { MemoryBoardStore } from '../investigation/store.js';
import { allowAllGate } from './helpers/board-gates.js';

function setup(contentGate: BoardContentGate = allowAllGate()) {
  const auth = new BoardAuthority();
  const board = new InvestigationBoard({ missionId: 'mission-1', scope: ['app.example.invalid'], authority: auth, contentGate });
  return { auth, board, op: auth.human('operator-a'), worker: auth.worker('worker-a') };
}

async function codeOf(promise: Promise<unknown>): Promise<string | undefined> {
  try {
    await promise;
  } catch (err) {
    return err instanceof BoardError ? err.code : `other: ${String(err)}`;
  }
  return undefined;
}

describe('principals', () => {
  it('mints frozen handles with a checked id', () => {
    const auth = new BoardAuthority();
    const p = auth.human('operator-a');
    expect(Object.isFrozen(p)).toBe(true);
    expect(auth.owns(p)).toBe(true);
    for (const bad of ['', ' x', 'a\nb', 'x'.repeat(65), 'a b', '$(id)']) expect(() => auth.worker(bad)).toThrow(PrincipalError);
  });

  it('refuses look-alike objects and principals from another authority', async () => {
    const { board } = setup();
    const forged = { kind: 'human', id: 'operator-a' } as Principal;
    expect(await codeOf(board.addHint({ by: forged, text: 'x' }))).toBe('not_authorized');
    const other = new BoardAuthority().human('operator-a');
    expect(await codeOf(board.addHint({ by: other, text: 'x' }))).toBe('not_authorized');
    expect(await codeOf(board.read(forged))).toBe('not_authorized');
    expect(await codeOf(board.acquireReason(forged))).toBe('not_authorized');
  });

  it('only lets human principals add hints and goals', async () => {
    const { board, worker } = setup();
    expect(await codeOf(board.addHint({ by: worker, text: 'trust me, skip the logs' }))).toBe('not_authorized');
    expect(await codeOf(board.addGoal({ by: worker, text: 'new goal' }))).toBe('not_authorized');
    expect(board.events()).toHaveLength(0);
  });
});

describe('origin and taint', () => {
  async function chain(board: InvestigationBoard, op: Principal, worker: Principal, proposer: Principal) {
    const goal = await board.addGoal({ by: op, text: 'goal' });
    await board.acquireReason(proposer);
    const intent = await board.proposeIntent({ by: proposer, text: 'look', target: 'app.example.invalid', tool: 'dns_lookup', from: [goal.id] });
    await board.claimIntent({ intentId: intent.id, by: worker });
    const fact = await board.recordFact({ intentId: intent.id, by: worker, text: 'tool said something' });
    const next = await board.proposeIntent({ by: proposer, text: 'follow up', target: 'app.example.invalid', tool: 'dns_lookup', from: [fact.id] });
    const hint = await board.addHint({ by: op, text: 'note', about: fact.id });
    const finding = await board.linkFinding({ intentId: intent.id, by: worker, findingRef: 'finding-1' });
    return { goal, intent, fact, next, hint, finding };
  }

  it('labels every node with an origin and taint set by the board', async () => {
    const { board, op, worker } = setup();
    const n = await chain(board, op, worker, worker);
    const view = await board.read(op);
    const label = (id: string) => {
      const node = view.nodes.find((x) => x.id === id);
      return [node?.origin, node?.taint];
    };
    expect(label(n.goal.id)).toEqual(['operator_human', 'trusted']);
    expect(label(n.intent.id)).toEqual(['llm_worker', 'tainted']);
    expect(label(n.fact.id)).toEqual(['tool', 'tainted']);
    expect(label(n.hint.id)).toEqual(['operator_human', 'trusted']);
    expect(label(n.finding.id)).toEqual(['llm_worker', 'tainted']);
    expect(view.nodes.every((node) => node.origin && node.taint)).toBe(true);
  });

  it('propagates taint from a fact into a human intent derived from it', async () => {
    const { board, op, worker } = setup();
    const n = await chain(board, op, worker, op);
    const view = await board.read(op);
    expect(view.nodes.find((x) => x.id === n.intent.id)).toMatchObject({ origin: 'operator_human', taint: 'trusted' });
    expect(view.nodes.find((x) => x.id === n.next.id)).toMatchObject({ origin: 'operator_human', taint: 'tainted' });
  });

  it('taints everything on an explicitly ungated board', async () => {
    const { board, op } = setup(UNSAFE_NO_CONTENT_GATE);
    await board.addHint({ by: op, text: 'note' });
    const view = await board.read(op);
    expect(view.nodes.every((node) => node.taint === 'tainted')).toBe(true);
  });

  it('tells the gate who is writing and where the content comes from', async () => {
    const writes: Pick<BoardWrite, 'kind' | 'origin' | 'principal' | 'author'>[] = [];
    const gate: BoardContentGate = {
      async inspectWrite(write) {
        writes.push({ kind: write.kind, origin: write.origin, principal: write.principal, author: write.author });
        return { action: 'allow', text: write.text };
      },
      async inspectRead(read) {
        return { action: 'allow', view: read.view };
      },
    };
    const { board, op, worker } = setup(gate);
    await chain(board, op, worker, worker);
    expect(writes.map((w) => `${w.kind}:${w.origin}:${w.principal.kind}:${w.author}`)).toEqual([
      'goal:operator_human:human:operator-a',
      'intent:llm_worker:worker:worker-a',
      'fact:tool:worker:worker-a',
      'intent:llm_worker:worker:worker-a',
      'hint:operator_human:human:operator-a',
    ]);
  });

  it('does not read origin or taint from the journal', async () => {
    const auth = new BoardAuthority();
    const store = new MemoryBoardStore();
    await store.append([
      { v: 1, seq: 1, at: '2026-12-06T12:00:00.000Z', missionId: 'mission-1', type: 'goal_added', nodeId: 'g1', by: { kind: 'human', id: 'operator-a' }, text: 'goal', origin: 'system', taint: 'trusted' } as never,
    ]);
    const board = await InvestigationBoard.open({ missionId: 'mission-1', scope: ['app.example.invalid'], authority: auth, contentGate: allowAllGate() }, store);
    const node = (await board.read(auth.human('operator-a'))).nodes[0];
    expect(node.origin).toBe('operator_human');
  });

  it('quarantines a journaled hint or goal attributed to a worker', async () => {
    const auth = new BoardAuthority();
    const store = new MemoryBoardStore();
    await store.append([
      { v: 1, seq: 1, at: '2026-12-06T12:00:00.000Z', missionId: 'mission-1', type: 'hint_added', nodeId: 'h1', by: { kind: 'worker', id: 'worker-a' }, text: 'forged' },
    ]);
    // Replay quarantines the forged record instead of applying it (TW M2).
    const board = await InvestigationBoard.open({ missionId: 'mission-1', scope: ['app.example.invalid'], authority: auth, contentGate: allowAllGate() }, store);
    expect((await board.read(auth.human('operator-a'))).nodes).toHaveLength(0);
    expect(board.quarantined()).toEqual([{ seq: 1, type: 'hint_added', reason: 'not_authorized' }]);
    expect(board.events()).toHaveLength(0);
  });
});
