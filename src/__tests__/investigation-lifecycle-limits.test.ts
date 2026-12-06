import { describe, expect, it } from 'vitest';
import { BoardError, InvestigationBoard, type BoardOptions } from '../investigation/board.js';
import { BoardAuthority } from '../investigation/principals.js';
import { allowAllGate } from './helpers/board-gates.js';

const auth = new BoardAuthority();
const op = auth.human('operator-a');
const reasoner = auth.worker('reasoner');
const looper = auth.worker('looper');

function setup(extra: Partial<BoardOptions> = {}) {
  let now = Date.parse('2026-12-06T12:00:00.000Z');
  const board = new InvestigationBoard({
    missionId: 'mission-1',
    scope: ['app.example.invalid'],
    authority: auth,
    contentGate: allowAllGate(),
    clock: () => now,
    claimTtlMs: 600_000,
    reasonTtlMs: 600_000,
    ...extra,
  });
  return { board, advance: (ms: number) => (now += ms) };
}

async function codeOf(promise: Promise<unknown>): Promise<string | undefined> {
  try {
    await promise;
  } catch (err) {
    return err instanceof BoardError ? err.code : `other: ${String(err)}`;
  }
  return undefined;
}

async function seeded(board: InvestigationBoard) {
  const goal = await board.addGoal({ by: op, text: 'find the cause of the spike' });
  await board.acquireReason(reasoner);
  const intent = await board.proposeIntent({ by: reasoner, text: 'resolve the host', target: 'app.example.invalid', tool: 'dns_lookup', from: [goal.id] });
  await board.releaseReason(reasoner);
  return intent;
}

describe('lifecycle events count against the write rate', () => {
  it('a worker looping release and claim is stopped by the rate limit and the journal stays bounded', async () => {
    const { board } = setup({ limits: { writesPerWindow: 20, windowMs: 60_000 } });
    const intent = await seeded(board);
    await board.claimIntent({ intentId: intent.id, by: looper });
    let refused: string | undefined;
    for (let cycle = 0; cycle < 200 && !refused; cycle++) {
      refused = await codeOf(board.releaseIntent(intent.id, looper));
      if (refused) break;
      const result = await codeOf(board.claimIntent({ intentId: intent.id, by: looper }));
      refused = result;
    }
    expect(refused).toBe('limit_reached');
    // The loop wrote at most one window's worth of events, not 200 cycles of them.
    expect(board.events().length).toBeLessThan(60);
    // A human is not locked out: the worker's limit is its own.
    await expect(board.addHint({ by: op, text: 'still here' })).resolves.toBeDefined();
  });

  it('a refused release or conclude changes no state', async () => {
    const { board } = setup({ limits: { writesPerWindow: 4, windowMs: 60_000 } });
    const intent = await seeded(board); // the reasoner used 3 of its own writes
    const worker = auth.worker('careful');
    await board.claimIntent({ intentId: intent.id, by: worker }); // write 1
    await board.recordFact({ intentId: intent.id, by: worker, text: 'a' }); // 2
    await board.recordFact({ intentId: intent.id, by: worker, text: 'b' }); // 3
    await board.recordFact({ intentId: intent.id, by: worker, text: 'c' }); // 4
    const before = board.events().length;
    expect(await codeOf(board.concludeIntent(intent.id, worker))).toBe('limit_reached');
    expect(await codeOf(board.releaseIntent(intent.id, worker))).toBe('limit_reached');
    expect(board.events()).toHaveLength(before);
    const view = await board.read(worker);
    expect(view.intents.find((state) => state.id === intent.id)).toMatchObject({ status: 'claimed', worker: 'careful' });
  });

  it('reason lock acquire and release are rate limited too', async () => {
    const { board } = setup({ limits: { writesPerWindow: 3, windowMs: 60_000 } });
    const spinner = auth.worker('spinner');
    await board.acquireReason(spinner);
    await board.releaseReason(spinner);
    await board.acquireReason(spinner);
    expect(await codeOf(board.releaseReason(spinner))).toBe('limit_reached');
    expect(await codeOf(board.acquireReason(spinner))).toBe('limit_reached');
  });

  it('claims refused before the gate (held by another) are not charged', async () => {
    const { board } = setup({ limits: { writesPerWindow: 3, windowMs: 60_000 } });
    const intent = await seeded(board);
    await board.claimIntent({ intentId: intent.id, by: looper });
    const other = auth.worker('poller');
    for (let i = 0; i < 10; i++) {
      const result = await board.claimIntent({ intentId: intent.id, by: other });
      expect(result.ok).toBe(false);
    }
  });
});
