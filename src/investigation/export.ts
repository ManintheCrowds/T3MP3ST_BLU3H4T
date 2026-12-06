/**
 * Graph export for the investigation board.
 *
 * Exports take a BoardView, which only comes from InvestigationBoard.read(),
 * so every export has already passed the board's content gate.
 *
 * - JSON: the full view, versioned, for archives and other tools.
 * - Mermaid: structure only (node kind, short id, intent status). Free text
 *   is left out on purpose so board content cannot inject markup into a
 *   rendered document.
 */

import type { BoardView } from './content-gate.js';
import type { InvestigationKind } from './types.js';

export const BOARD_EXPORT_FORMAT = 't3mp3st.investigation-board/v1';

export type BoardExportFormat = 'json' | 'mermaid';

export interface BoardJsonExport extends BoardView {
  format: typeof BOARD_EXPORT_FORMAT;
}

export function exportBoardJson(view: BoardView): string {
  const doc: BoardJsonExport = { format: BOARD_EXPORT_FORMAT, ...structuredClone(view) };
  return `${JSON.stringify(doc, null, 2)}\n`;
}

const SHAPES: Record<InvestigationKind, [string, string]> = {
  goal: ['([', '])'],
  intent: ['[', ']'],
  fact: ['[(', ')]'],
  finding: ['[[', ']]'],
  hint: ['>', ']'],
};

export function exportBoardMermaid(view: BoardView): string {
  const ids = new Map<string, string>();
  view.nodes.forEach((node, index) => ids.set(node.id, `n${index + 1}`));
  const status = new Map(view.intents.map((intent) => [intent.id, intent.status]));
  const lines = ['flowchart LR'];
  for (const node of view.nodes) {
    const alias = ids.get(node.id) as string;
    const [open, close] = SHAPES[node.kind];
    const short = node.id.replace(/[^A-Za-z0-9]/g, '').slice(0, 8);
    const extra = node.kind === 'intent' ? ` ${status.get(node.id) ?? 'open'}` : '';
    lines.push(`  ${alias}${open}"${node.kind} ${short}${extra}"${close}`);
  }
  for (const edge of view.edges) {
    const from = ids.get(edge.from);
    const to = ids.get(edge.to);
    if (from && to) lines.push(`  ${from} -->|${edge.kind}| ${to}`);
  }
  return `${lines.join('\n')}\n`;
}

export function exportBoard(view: BoardView, format: BoardExportFormat): string {
  if (format === 'json') return exportBoardJson(view);
  if (format === 'mermaid') return exportBoardMermaid(view);
  throw new Error(`unknown export format ${String(format)}`);
}
