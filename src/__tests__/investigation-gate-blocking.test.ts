import { describe, expect, it } from 'vitest';
import { InvestigationBoard } from '../investigation/board.js';
import type { BoardContentGate } from '../investigation/content-gate.js';
import { callGate, ContentGateFailure } from '../investigation/gate-call.js';
import { BoardAuthority } from '../investigation/principals.js';

const auth = new BoardAuthority();
const op = auth.human('operator-a');

function busy(ms: number): void {
  const end = performance.now() + ms;
  while (performance.now() < end) {
    /* a gate that computes synchronously and holds the event loop */
  }
}

describe('a gate that blocks the event loop is a failed gate (TW N-5)', () => {
  it('callGate discards an answer that arrived after the deadline', async () => {
    await expect(
      callGate(async () => {
        busy(120);
        return 'late but valid';
      }, 40),
    ).rejects.toMatchObject({ cause: 'timeout' });
    await expect(callGate(async () => 'fast', 40)).resolves.toBe('fast');
  });

  it('the board refuses a write whose gate blocked past the deadline, and stores nothing', async () => {
    const gate: BoardContentGate = {
      inspectWrite: async (w) => {
        busy(120);
        return { action: 'allow', text: w.text };
      },
      inspectRead: async (r) => ({ action: 'allow', view: r.view }),
    };
    const board = new InvestigationBoard({ missionId: 'mission-1', scope: [], authority: auth, contentGate: gate, contentGateTimeoutMs: 40 });
    await expect(board.addHint({ by: op, text: 'slow' })).rejects.toMatchObject({ code: 'content_gate_failed' });
    expect(board.events()).toHaveLength(0);
  });

  it('and a read whose gate blocked past the deadline', async () => {
    let slow = false;
    const gate: BoardContentGate = {
      inspectWrite: async (w) => ({ action: 'allow', text: w.text }),
      inspectRead: async (r) => {
        if (slow) busy(120);
        return { action: 'allow', view: r.view };
      },
    };
    const board = new InvestigationBoard({ missionId: 'mission-1', scope: [], authority: auth, contentGate: gate, contentGateTimeoutMs: 40 });
    await board.addHint({ by: op, text: 'ok' });
    slow = true;
    await expect(board.read(op)).rejects.toMatchObject({ code: 'content_gate_failed' });
  });

  it('ContentGateFailure is what callers see', async () => {
    const err = await callGate(async () => {
      busy(80);
      return 1;
    }, 20).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ContentGateFailure);
  });
});
