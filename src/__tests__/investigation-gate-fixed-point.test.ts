import { describe, expect, it } from 'vitest';
import { InvestigationBoard } from '../investigation/board.js';
import type { BoardContentGate } from '../investigation/content-gate.js';
import { BoardAuthority } from '../investigation/principals.js';

function setup(rewrite: (text: string) => string, maxRounds?: number) {
  const seen: string[] = [];
  const gate: BoardContentGate = {
    async inspectWrite(write) {
      seen.push(write.text);
      if (write.text.includes('FORBIDDEN')) return { action: 'reject', reason: 'blocked' };
      return { action: 'allow', text: rewrite(write.text) };
    },
    async inspectRead(read) {
      return { action: 'allow', view: read.view };
    },
  };
  const auth = new BoardAuthority();
  const op = auth.human('operator-a');
  const board = new InvestigationBoard({ missionId: 'mission-1', scope: ['app.example.invalid'], authority: auth, contentGate: gate, contentGateMaxRounds: maxRounds });
  return { board, op, seen };
}

describe('a rewriting gate must reach a fixed point', () => {
  it('re-checks sanitized text and stores the settled value', async () => {
    // One pass removes one layer of [[ ]]; nested markers need several passes.
    const { board, op, seen } = setup((t) => t.replace('[[', '').replace(']]', ''));
    const hint = await board.addHint({ by: op, text: 'a [[[[b]]]] c' });
    expect(hint.label).toBe('a b c');
    expect(seen).toEqual(['a [[[[b]]]] c', 'a [[b]] c', 'a b c']);
  });

  it('rejects text that the gate only lets through after unwrapping', async () => {
    // Sanitizing reveals a payload the gate would reject on a second look.
    const { board, op } = setup((t) => t.replace('FORB<x>IDDEN', 'FORBIDDEN'));
    await expect(board.addHint({ by: op, text: 'please FORB<x>IDDEN' })).rejects.toMatchObject({ code: 'content_rejected' });
  });

  it('fails closed when the text never settles', async () => {
    const { board, op, seen } = setup((t) => `${t}!`.slice(-50));
    await expect(board.addHint({ by: op, text: 'grows' })).rejects.toMatchObject({ code: 'content_gate_failed', message: 'content gate failed' });
    expect(seen).toHaveLength(3);
    expect(board.events().filter((e) => e.type === 'hint_added')).toHaveLength(0);
  });

  it('honours a configured round limit and validates it', async () => {
    const { board, op, seen } = setup((t) => t.replace('[[', '').replace(']]', ''), 1);
    await expect(board.addHint({ by: op, text: '[[x]]' })).rejects.toMatchObject({ code: 'content_gate_failed' });
    expect(seen).toHaveLength(1);
    expect(() => setup((t) => t, 0)).toThrow();
    expect(() => setup((t) => t, 11)).toThrow();
    expect(() => setup((t) => t, 1.5)).toThrow();
  });

  it('an unchanged allow takes exactly one round', async () => {
    const { board, op, seen } = setup((t) => t);
    await board.addHint({ by: op, text: 'plain' });
    expect(seen).toEqual(['plain']);
  });
});
