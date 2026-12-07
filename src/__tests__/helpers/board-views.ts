/**
 * Real branded views for prompt tests (Round 7, TW r6 N-1 / Auditor r6 NIT2). The view brand is bound
 * to the board that minted it and the brander is private to board.ts, so a test cannot brand a
 * hand-built object any more. These helpers build a real InvestigationBoard (allow-all gate unless one
 * is given), write the requested nodes through its public API, and return the view board.read() hands
 * back, together with the board to pass as `renderBoardPrompt(view, { board })`.
 */
import { InvestigationBoard } from '../../investigation/board.js';
import type { BoardContentGate, BoardView } from '../../investigation/content-gate.js';
import { BoardAuthority, type Principal } from '../../investigation/principals.js';
import { renderBoardPrompt, type BoardPrompt, type RenderOptions } from '../../investigation/prompt.js';
import { allowAllGate } from './board-gates.js';

export interface ViewNode {
  /** goal and hint are operator nodes; fact, intent and finding are worker nodes (`label` is the finding ref). Default: fact. */
  kind?: 'goal' | 'hint' | 'fact' | 'intent' | 'finding';
  label: string;
}
export interface BoardViewFixture {
  board: InvestigationBoard;
  view: BoardView;
  human: Principal;
  worker: Principal;
  /** renderBoardPrompt(view, { board, ...options }) */
  render(options: Omit<RenderOptions, 'board'>): BoardPrompt;
}

const SCOPE = ['app.example.invalid', '192.0.2.10'];

export function newTestBoard(authority: BoardAuthority, missionId = 'mission-1', gate: BoardContentGate = allowAllGate()): InvestigationBoard {
  return new InvestigationBoard({ missionId, scope: SCOPE, authority, assetIds: ['asset-1'], contentGate: gate });
}

/** Writes `nodes` in order (a worker intent is created lazily the first time a fact or intent is needed) and reads the board. */
export async function realView(nodes: ReadonlyArray<ViewNode | string>, options: { missionId?: string; gate?: BoardContentGate } = {}): Promise<BoardViewFixture> {
  const authority = new BoardAuthority();
  const human = authority.human('operator-a');
  const reasoner = authority.worker('reasoner');
  const worker = authority.worker('worker-a');
  const board = newTestBoard(authority, options.missionId, options.gate);
  let anchorGoal: string | undefined;
  let claimed: string | undefined;
  const ensureGoal = async (): Promise<string> => (anchorGoal ??= (await board.addGoal({ by: human, text: 'confirm whether the login spike is an attack' })).id);
  const ensureIntent = async (text: string): Promise<string> => {
    const goal = await ensureGoal();
    await board.acquireReason(reasoner);
    const intent = await board.proposeIntent({ by: reasoner, text, target: 'app.example.invalid', tool: 'dns_lookup', from: [goal] });
    await board.releaseReason(reasoner);
    return intent.id;
  };
  for (const raw of nodes) {
    const n: ViewNode = typeof raw === 'string' ? { label: raw } : raw;
    const kind = n.kind ?? 'fact';
    if (kind === 'goal') await board.addGoal({ by: human, text: n.label });
    else if (kind === 'hint') await board.addHint({ by: human, text: n.label });
    else if (kind === 'intent') await ensureIntent(n.label);
    else {
      if (!claimed) {
        claimed = await ensureIntent('resolve the host behind the spike');
        await board.claimIntent({ intentId: claimed, by: worker });
      }
      if (kind === 'finding') await board.linkFinding({ intentId: claimed, by: worker, findingRef: n.label });
      else await board.recordFact({ intentId: claimed, by: worker, text: n.label });
    }
  }
  const view = await board.read(human);
  return { board, view, human, worker, render: (o) => renderBoardPrompt(view, { board, ...o }) };
}
