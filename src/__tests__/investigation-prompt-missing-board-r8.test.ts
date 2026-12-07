/**
 * Round 8 (TW r7 LOW-2): renderBoardPrompt without options.board used to throw a raw TypeError from
 * viewBrandStatus. It still failed closed, but a caller got no actionable error. It is now a
 * PromptRenderError('missing_board'); a wrong-type board is the same error, and an object that is not
 * the minting board is still `foreign_view`.
 */
import { describe, expect, it } from 'vitest';
import { InvestigationBoard } from '../investigation/board.js';
import { BoardAuthority } from '../investigation/principals.js';
import { PromptRenderError, renderBoardPrompt } from '../investigation/prompt.js';
import { allowAllGate } from './helpers/board-gates.js';

const AUTH = new BoardAuthority();
const human = AUTH.human('operator-a');
const mk = () => new InvestigationBoard({ missionId: 'mission-1', scope: ['app.example.invalid', '192.0.2.10'], authority: AUTH, assetIds: ['asset-1'], contentGate: allowAllGate() });
const codeOf = (fn: () => unknown): string => {
  try {
    fn();
  } catch (e) {
    return e instanceof PromptRenderError ? e.code : `other:${e instanceof Error ? e.constructor.name : String(e)}`;
  }
  return 'no_throw';
};

describe('r8: renderBoardPrompt without a board is a clear PromptRenderError', () => {
  it('a missing, null or wrong-type options.board is missing_board, never a TypeError', async () => {
    const board = mk();
    const view = await board.read(human);
    const instructions = 'Review the board.';
    const bad: unknown[] = [undefined, null, 'board', 7, false];
    for (const b of bad) expect(codeOf(() => renderBoardPrompt(view, { board: b as never, instructions })), String(b)).toBe('missing_board');
    expect(codeOf(() => renderBoardPrompt(view, { instructions } as never))).toBe('missing_board');
    expect(codeOf(() => renderBoardPrompt(view, undefined as never))).toBe('missing_board');
    expect(codeOf(() => renderBoardPrompt(view, null as never))).toBe('missing_board');
  });

  it('the error is a PromptRenderError with a readable message', async () => {
    const view = await mk().read(human);
    try {
      renderBoardPrompt(view, { instructions: 'x' } as never);
      expect.unreachable();
    } catch (e) {
      expect(e).toBeInstanceOf(PromptRenderError);
      expect((e as Error).message).toBe('board prompt refused: missing_board');
    }
  });

  it('a malformed view is still bad_view first, and an object that is not the minting board is still foreign_view', async () => {
    const board = mk();
    expect(codeOf(() => renderBoardPrompt({} as never, { instructions: 'x' } as never))).toBe('bad_view');
    const view = await board.read(human);
    expect(codeOf(() => renderBoardPrompt(view, { board: {} as never, instructions: 'x' }))).toBe('foreign_view');
    expect(codeOf(() => renderBoardPrompt(view, { board, instructions: 'x' }))).toBe('no_throw');
  });
});
