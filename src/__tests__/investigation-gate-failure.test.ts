import { describe, expect, it, vi } from 'vitest';
import { InvestigationBoard } from '../investigation/board.js';
import type { BoardContentGate } from '../investigation/content-gate.js';
import { BoardAuthority } from '../investigation/principals.js';

type Behaviour = 'throw' | 'hang' | 'malformed';

const MALFORMED_WRITES: unknown[] = [
  undefined,
  null,
  'allow',
  { action: 'allow' },
  { action: 'allow', text: 42 },
  { action: 'allow', text: 'x', extra: true },
  { action: 'reject' },
  { action: 'maybe', text: 'x' },
  ['allow', 'x'],
];

const MALFORMED_READS: unknown[] = [undefined, { action: 'allow' }, { action: 'allow', view: {}, note: 'x' }, { action: 'reject', reason: 1 }, { action: 'ALLOW', view: {} }];

function gateThat(write: Behaviour | 'ok', read: Behaviour | 'ok', malformed: unknown = { action: 'allow' }): BoardContentGate {
  const act = async <T,>(how: Behaviour | 'ok', ok: T): Promise<T> => {
    if (how === 'throw') throw new Error('gate exploded with secret detail');
    if (how === 'hang') return new Promise<T>(() => undefined);
    if (how === 'malformed') return malformed as T;
    return ok;
  };
  return {
    inspectWrite: (w) => act(write, { action: 'allow' as const, text: w.text }),
    inspectRead: (r) => act(read, { action: 'allow' as const, view: r.view }),
  };
}

function board(gate: BoardContentGate, timeoutMs?: number) {
  const auth = new BoardAuthority();
  const op = auth.human('operator-a');
  return { board: new InvestigationBoard({ missionId: 'mission-1', scope: ['app.example.invalid'], authority: auth, contentGate: gate, contentGateTimeoutMs: timeoutMs }), op };
}

describe('content gate failures fail closed with one fixed error', () => {
  for (const how of ['throw', 'malformed'] as const) {
    it(`a write gate that does "${how}" refuses the write`, async () => {
      const { board: b, op } = board(gateThat(how, 'ok'));
      const err = await b.addHint({ by: op, text: 'h' }).catch((e: Error & { code?: string }) => e);
      expect(err).toMatchObject({ code: 'content_gate_failed', message: 'content gate failed' });
      expect(b.events().filter((e) => e.type === 'hint_added')).toHaveLength(0);
    });
    it(`a read gate that does "${how}" refuses the read`, async () => {
      const { board: b, op } = board(gateThat('ok', how));
      await expect(b.read(op)).rejects.toMatchObject({ code: 'content_gate_failed', message: 'content gate failed' });
    });
  }

  it('every malformed write verdict is refused', async () => {
    for (const verdict of MALFORMED_WRITES) {
      const { board: b, op } = board(gateThat('malformed', 'ok', verdict));
      await expect(b.addGoal({ by: op, text: 'g' })).rejects.toMatchObject({ code: 'content_gate_failed' });
    }
  });

  it('every malformed read verdict is refused', async () => {
    for (const verdict of MALFORMED_READS) {
      const { board: b, op } = board(gateThat('ok', 'malformed', verdict));
      await expect(b.read(op)).rejects.toMatchObject({ code: 'content_gate_failed' });
    }
  });

  it('a hanging gate times out at the default 2 s', async () => {
    vi.useFakeTimers();
    try {
      const { board: b, op } = board(gateThat('hang', 'hang'));
      const write = b.addHint({ by: op, text: 'h' }).catch((e: Error) => e);
      await vi.advanceTimersByTimeAsync(1_999);
      let settled = false;
      void write.then(() => (settled = true));
      await Promise.resolve();
      expect(settled).toBe(false);
      await vi.advanceTimersByTimeAsync(2);
      expect(await write).toMatchObject({ code: 'content_gate_failed' });
      const read = b.read(op).catch((e: Error) => e);
      await vi.advanceTimersByTimeAsync(2_001);
      expect(await read).toMatchObject({ code: 'content_gate_failed' });
    } finally {
      vi.useRealTimers();
    }
  });

  it('the timeout is configurable and must be positive', async () => {
    const { board: b, op } = board(gateThat('hang', 'ok'), 20);
    await expect(b.addHint({ by: op, text: 'h' })).rejects.toMatchObject({ code: 'content_gate_failed' });
    expect(() => board(gateThat('ok', 'ok'), 0)).toThrow();
    expect(() => board(gateThat('ok', 'ok'), Number.NaN)).toThrow();
  });

  it('a failed gate call leaves the board usable', async () => {
    let fail = true;
    const gate: BoardContentGate = {
      async inspectWrite(w) {
        if (fail) throw new Error('down');
        return { action: 'allow', text: w.text };
      },
      async inspectRead(r) {
        return { action: 'allow', view: r.view };
      },
    };
    const { board: b, op } = board(gate);
    await expect(b.addHint({ by: op, text: 'h' })).rejects.toMatchObject({ code: 'content_gate_failed' });
    fail = false;
    await b.addHint({ by: op, text: 'h2' });
    expect((await b.read(op)).nodes).toHaveLength(1);
  });
});
