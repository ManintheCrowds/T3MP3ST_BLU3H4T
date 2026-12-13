import { describe, expect, it } from 'vitest';
import { InvestigationBoard } from '../investigation/board.js';
import type { BoardContentGate } from '../investigation/content-gate.js';
import { BoardAuthority } from '../investigation/principals.js';

function setup(onWrite?: () => void) {
  const auth = new BoardAuthority();
  const op = auth.human('operator-a');
  const a = auth.worker('worker-a');
  const gate: BoardContentGate = {
    async inspectWrite(write) {
      onWrite?.();
      return { action: 'allow', text: write.text };
    },
    async inspectRead(read) {
      return { action: 'allow', view: read.view };
    },
  };
  const board = new InvestigationBoard({ missionId: 'mission-1', scope: ['app.example.invalid'], authority: auth, contentGate: gate });
  return { board, op, a };
}

/** An input whose getters count reads and switch to `later` after the first read. */
function shifting<T extends object>(first: T, later: Partial<T>, reads: Record<string, number>): T {
  const out = {} as T;
  for (const key of Object.keys(first) as (keyof T & string)[]) {
    Object.defineProperty(out, key, {
      enumerable: true,
      get() {
        reads[key] = (reads[key] ?? 0) + 1;
        return reads[key] === 1 || !(key in later) ? first[key] : later[key];
      },
    });
  }
  return out;
}

describe('public methods read each input field once', () => {
  it('proposeIntent checks and stores the same target, tool and text', async () => {
    const { board, op, a } = setup();
    const goal = await board.addGoal({ by: op, text: 'g' });
    await board.acquireReason(a);
    const reads: Record<string, number> = {};
    const input = shifting(
      { by: a, text: 'probe dns', target: 'app.example.invalid', tool: 'dns_lookup', from: [goal.id] },
      { text: 'swapped', target: 'other.example.test', tool: 'exploit_run' },
      reads,
    );
    await board.proposeIntent(input);
    const view = await board.read(op);
    expect(view.intents[0]).toMatchObject({ target: 'app.example.invalid', tool: 'dns_lookup' });
    expect(view.nodes.find((n) => n.kind === 'intent')?.label).toBe('probe dns');
    for (const key of ['by', 'text', 'target', 'tool', 'from']) expect(reads[key]).toBe(1);
  });

  it('a from array mutated while the gate runs does not change the write', async () => {
    const from: string[] = [];
    let armed = false;
    const { board, op, a } = setup(() => {
      if (armed) from.splice(0, from.length, 'no-such-node');
    });
    const goal = await board.addGoal({ by: op, text: 'g' });
    from.push(goal.id);
    armed = true;
    await board.acquireReason(a);
    const intent = await board.proposeIntent({ by: a, text: 't', target: 'app.example.invalid', tool: 'dns_lookup', from });
    expect((await board.read(op)).edges).toContainEqual(expect.objectContaining({ from: goal.id, to: intent.id }));
  });

  it('addHint reads about once', async () => {
    const { board, op } = setup();
    const goal = await board.addGoal({ by: op, text: 'g' });
    const reads: Record<string, number> = {};
    const hint = await board.addHint(shifting({ by: op, text: 'look here', about: goal.id }, { about: 'missing' }, reads));
    expect(reads.about).toBe(1);
    expect((await board.read(op)).edges).toContainEqual(expect.objectContaining({ from: hint.id, to: goal.id }));
  });

  it('refuses a non-object input with bad_input', async () => {
    const { board } = setup();
    await expect(board.addGoal(null as never)).rejects.toMatchObject({ code: 'bad_input' });
  });
});
