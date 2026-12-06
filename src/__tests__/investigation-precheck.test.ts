import { describe, expect, it } from 'vitest';
import { InvestigationBoard } from '../investigation/board.js';
import type { BoardContentGate, BoardWrite } from '../investigation/content-gate.js';
import { BoardAuthority } from '../investigation/principals.js';

function countingGate(onWrite?: (write: BoardWrite) => Promise<void>) {
  const writes: BoardWrite[] = [];
  const gate: BoardContentGate = {
    async inspectWrite(write) {
      writes.push(write);
      if (onWrite) await onWrite(write);
      return { action: 'allow', text: write.text };
    },
    async inspectRead(read) {
      return { action: 'allow', view: read.view };
    },
  };
  return { gate, writes };
}

async function setup(onWrite?: (write: BoardWrite) => Promise<void>) {
  const auth = new BoardAuthority();
  const op = auth.human('operator-a');
  const a = auth.worker('worker-a');
  const b = auth.worker('worker-b');
  const counted = countingGate(onWrite);
  const board = new InvestigationBoard({ missionId: 'mission-1', scope: ['app.example.invalid'], authority: auth, contentGate: counted.gate });
  const goal = await board.addGoal({ by: op, text: 'map the service' });
  counted.writes.length = 0;
  return { board, op, a, b, goal, writes: counted.writes };
}

describe('structural checks run before the content gate', () => {
  it('a proposer without the reason lock never reaches the gate', async () => {
    const { board, b, goal, writes } = await setup();
    await expect(board.proposeIntent({ by: b, text: 't', target: 'app.example.invalid', tool: 'dns_lookup', from: [goal.id] })).rejects.toMatchObject({ code: 'reason_lock' });
    expect(writes).toHaveLength(0);
  });

  it('an intent from a missing or wrong-kind node never reaches the gate', async () => {
    const { board, a, writes } = await setup();
    await board.acquireReason(a);
    await expect(board.proposeIntent({ by: a, text: 't', target: 'app.example.invalid', tool: 'dns_lookup', from: ['no-such-node'] })).rejects.toMatchObject({ code: 'illegal' });
    expect(writes).toHaveLength(0);
  });

  it('a fact from a worker without a live claim never reaches the gate', async () => {
    const { board, a, b, goal, writes } = await setup();
    await board.acquireReason(a);
    const intent = await board.proposeIntent({ by: a, text: 't', target: 'app.example.invalid', tool: 'dns_lookup', from: [goal.id] });
    writes.length = 0;
    await expect(board.recordFact({ intentId: intent.id, by: b, text: 'f' })).rejects.toMatchObject({ code: 'not_held' });
    await expect(board.recordFact({ intentId: 'missing', by: b, text: 'f' })).rejects.toMatchObject({ code: 'not_found' });
    expect(writes).toHaveLength(0);
  });

  it('a hint about a missing node never reaches the gate', async () => {
    const { board, op, writes } = await setup();
    await expect(board.addHint({ by: op, text: 'h', about: 'missing' })).rejects.toMatchObject({ code: 'illegal' });
    expect(writes).toHaveLength(0);
  });
});

describe('structural checks are repeated under the lock', () => {
  it('a reason lock released while the gate runs refuses the proposal', async () => {
    const hook: { release?: () => Promise<void> } = {};
    const { board, a, goal } = await setup(async () => {
      if (hook.release) await hook.release();
    });
    await board.acquireReason(a);
    hook.release = async () => board.releaseReason(a);
    await expect(board.proposeIntent({ by: a, text: 't', target: 'app.example.invalid', tool: 'dns_lookup', from: [goal.id] })).rejects.toMatchObject({ code: 'reason_lock' });
  });

  it('a claim released while the gate runs refuses the fact', async () => {
    let during: (() => Promise<void>) | undefined;
    const { board, op, a, goal } = await setup(async () => {
      if (during) await during();
    });
    await board.acquireReason(a);
    const intent = await board.proposeIntent({ by: a, text: 't', target: 'app.example.invalid', tool: 'dns_lookup', from: [goal.id] });
    expect((await board.claimIntent({ intentId: intent.id, by: a })).ok).toBe(true);
    during = async () => {
      during = undefined;
      await board.releaseIntent(intent.id, a);
    };
    await expect(board.recordFact({ intentId: intent.id, by: a, text: 'f' })).rejects.toMatchObject({ code: 'not_held' });
    expect((await board.read(op)).nodes.filter((n) => n.kind === 'fact')).toHaveLength(0);
  });
});
