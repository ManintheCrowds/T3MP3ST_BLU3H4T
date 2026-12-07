/**
 * Round 8 (Auditor r7 NIT1): the mission term in viewBrandStatus had no test that needed it. Removing
 * `sameMission` survived because, for an unmodified board, "same board" already implies "same mission".
 * The term is defence in depth for the one case where they diverge: a board whose missionId changes
 * after it minted a view (the field is `readonly` in TypeScript only). A view minted under one mission
 * must not render as trusted context for the same board object under another.
 */
import { describe, expect, it } from 'vitest';
import { InvestigationBoard, viewBrandStatus } from '../investigation/board.js';
import { BoardAuthority } from '../investigation/principals.js';
import { PromptRenderError, renderBoardPrompt } from '../investigation/prompt.js';
import { allowAllGate } from './helpers/board-gates.js';

const AUTH = new BoardAuthority();
const human = AUTH.human('operator-a');
const mk = (missionId: string) => new InvestigationBoard({ missionId, scope: ['app.example.invalid', '192.0.2.10'], authority: AUTH, assetIds: ['asset-1'], contentGate: allowAllGate() });

describe('r8: the view brand is bound to the mission it was minted under', () => {
  it('control: an untouched board accepts its own view', async () => {
    const board = mk('mission-1');
    const view = await board.read(human);
    expect(viewBrandStatus(view, board)).toBe('ok');
    expect(() => renderBoardPrompt(view, { board, instructions: 'Review the board.' })).not.toThrow();
  });

  it('the same board object under a changed mission id refuses the old view as foreign', async () => {
    const board = mk('mission-1');
    await board.addHint({ by: human, text: 'Prioritise the login surface.' });
    const view = await board.read(human);
    (board as unknown as { missionId: string }).missionId = 'mission-2';
    expect(viewBrandStatus(view, board)).toBe('foreign');
    let code = '';
    try {
      renderBoardPrompt(view, { board, instructions: 'Review the board.' });
    } catch (e) {
      code = e instanceof PromptRenderError ? e.code : String(e);
    }
    expect(code).toBe('foreign_view');
  });

  it('a view minted after the change is accepted under the new mission (the check is not a lockout)', async () => {
    const board = mk('mission-1');
    (board as unknown as { missionId: string }).missionId = 'mission-2';
    const view = await board.read(human);
    expect(viewBrandStatus(view, board)).toBe('ok');
  });
});
