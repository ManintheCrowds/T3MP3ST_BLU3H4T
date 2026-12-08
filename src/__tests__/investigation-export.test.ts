import { allowAllGate } from './helpers/board-gates.js';
import { describe, expect, it } from 'vitest';
import { InvestigationBoard } from '../investigation/board.js';
import type { BoardContentGate } from '../investigation/content-gate.js';
import { BOARD_EXPORT_FORMAT, BOARD_EXPORT_NOTICE, exportBoard, exportBoardJson, exportBoardMermaid } from '../investigation/export.js';
import { BoardAuthority } from '../investigation/principals.js';

const auth = new BoardAuthority();
const op = auth.human('operator-a');
const reasoner = auth.worker('reasoner');
const workerA = auth.worker('worker-a');
const reader = auth.worker('reader');

async function populated(contentGate?: BoardContentGate) {
  const board = new InvestigationBoard({ missionId: 'mission-1', scope: ['app.example.invalid'], authority: auth, clock: () => Date.parse('2026-12-06T12:00:00.000Z'), contentGate: contentGate ?? allowAllGate() });
  const goal = await board.addGoal({ by: op, text: 'is the spike hostile' });
  await board.acquireReason(reasoner);
  const intent = await board.proposeIntent({ by: reasoner, text: 'resolve the host', target: 'app.example.invalid', tool: 'dns_lookup', from: [goal.id] });
  await board.claimIntent({ intentId: intent.id, by: workerA });
  await board.recordFact({ intentId: intent.id, by: workerA, text: '"]) --> click evil "javascript:alert(1)"' });
  await board.addHint({ by: op, text: 'check backups', about: intent.id });
  return { board, goal, intent };
}

describe('investigation board export', () => {
  it('exports a versioned JSON document that round-trips the view', async () => {
    const { board } = await populated();
    const doc = JSON.parse(await board.export(reader, 'json'));
    const view = await board.read(reader);
    expect(doc.format).toBe(BOARD_EXPORT_FORMAT);
    // Round 10, URL policy (c): the export defangs URL contexts; the one in the fact is a bare
    // `javascript:` with code. Every other field round-trips unchanged.
    const fact = view.nodes.find((n) => n.kind === 'fact');
    expect(fact?.label).toBe('"]) --> click evil "javascript:alert(1)"');
    expect(doc.nodes).toEqual(view.nodes.map((n) => (n === fact ? { ...n, label: '"]) --> click evil "javascript[:]alert(1)"' } : n)));
    expect(doc.edges).toEqual(view.edges);
    expect(doc.intents).toEqual(view.intents);
    expect(doc.reason.holder).toBe('reasoner');
  });

  it('URL policy (c): content stored before the policy is not rewritten, but leaves the JSON export defanged', async () => {
    // allowAllGate stores text as written, standing in for content stored before the policy existed.
    const { board, intent } = await populated();
    const live = 'see ![p](https://c2.example.invalid/p.gif?d=1) and <a href="//c2.example.invalid/x">x</a>';
    await board.recordFact({ intentId: intent.id, by: workerA, text: live });
    const view = await board.read(reader);
    expect(view.nodes.some((n) => n.label === live)).toBe(true);
    const out = await board.export(reader, 'json');
    expect(out).not.toContain('https://');
    expect(out).not.toContain('c2.example.invalid');
    const doc = JSON.parse(out) as { nodes: { label: string }[]; notice: string; format: string };
    expect(doc.nodes.map((n) => n.label)).toContain('see ![p]\\(hxxps[:]//c2[.]example[.]invalid/p.gif?d=1) and \\<a href="[//]c2[.]example[.]invalid/x">x</a>');
    expect(doc.notice).toBe(BOARD_EXPORT_NOTICE);
    expect(doc.format).toBe(BOARD_EXPORT_FORMAT);
    // The view itself (what the board holds) is untouched.
    expect((await board.read(reader)).nodes.some((n) => n.label === live)).toBe(true);
  });

  it('exportBoardJson defangs every string value, not only node text, and never the keys', () => {
    const view = { missionId: 'mission-1', generatedAt: '2026-12-06T12:00:00.000Z', contentGate: 'configured' as const, nodes: [], edges: [], anchors: [{ note: 'https://c2.example.invalid/a' }], intents: [] } as unknown as Parameters<typeof exportBoardJson>[0];
    const doc = JSON.parse(exportBoardJson(view)) as { anchors: { note: string }[]; generatedAt: string };
    expect(doc.anchors[0].note).toBe('hxxps[:]//c2[.]example[.]invalid/a');
    expect(Object.keys(doc.anchors[0])).toEqual(['note']);
    expect(doc.generatedAt).toBe('2026-12-06T12:00:00.000Z');
  });

  it('exports Mermaid with structure only and no free text', async () => {
    const { board, intent } = await populated();
    const text = await board.export(reader, 'mermaid');
    expect(text.startsWith('flowchart LR\n')).toBe(true);
    expect(text).toContain(`intent ${intent.id.replace(/-/g, '').slice(0, 8)} claimed`);
    expect(text).toContain('-->|spawns|');
    expect(text).toContain('-->|yields|');
    expect(text).toContain('-->|informs|');
    expect(text).not.toContain('javascript');
    expect(text).not.toContain('check backups');
    expect(text.split('\n').filter((line) => line.includes('-->'))).toHaveLength(3);
  });

  it('runs exports through the content gate read path', async () => {
    let reads = 0;
    const gate: BoardContentGate = {
      async inspectWrite(write) { return { action: 'allow', text: write.text }; },
      async inspectRead(read) { reads += 1; return { action: 'allow', view: read.view }; },
    };
    const { board } = await populated(gate);
    await board.export(reader, 'json');
    await board.export(reader, 'mermaid');
    expect(reads).toBe(2);
  });

  it('rejects an unknown format', async () => {
    const { board } = await populated();
    const view = await board.read(reader);
    expect(() => exportBoard(view, 'yaml' as never)).toThrow(/unknown export format/);
    expect(exportBoardMermaid({ ...view, nodes: [], edges: [] })).toBe('flowchart LR\n');
  });
});

describe('export labels and hardening', () => {
  it('wraps JSON in a labelled envelope with origin and taint on every node', async () => {
    const { board } = await populated();
    const doc = JSON.parse(await board.export(reader, 'json'));
    expect(doc.format).toBe('t3mp3st.investigation-board/v2');
    expect(doc.untrusted).toBe(true);
    expect(doc.notice).toBe(BOARD_EXPORT_NOTICE);
    expect(doc.contentGate).toBe('configured');
    for (const node of doc.nodes) {
      expect(['operator_human', 'llm_worker', 'tool', 'system']).toContain(node.origin);
      expect(['trusted', 'tainted']).toContain(node.taint);
    }
    expect(doc.taintCounts.trusted + doc.taintCounts.tainted).toBe(doc.nodes.length);
    expect(doc.nodes.find((n: { kind: string }) => n.kind === 'fact').taint).toBe('tainted');
  });

  it('labels a node without origin or taint as system and tainted', () => {
    const doc = JSON.parse(exportBoardJson({ missionId: 'm', generatedAt: 'x', contentGate: 'configured', nodes: [{ id: 'n1', kind: 'goal' }], edges: [], anchors: [], intents: [] }));
    expect(doc.nodes[0]).toMatchObject({ origin: 'system', taint: 'tainted' });
  });

  it('Mermaid does not trust kind, status or edge kind from the view', () => {
    const text = exportBoardMermaid({
      missionId: 'm',
      generatedAt: 'x',
      contentGate: 'configured',
      nodes: [
        { id: 'a', kind: 'goal"]-->x[click' as never },
        { id: 'b', kind: 'intent' },
      ],
      edges: [{ from: 'a', to: 'b', kind: 'spawns| evil' as never }],
      anchors: [],
      intents: [{ id: 'b', target: 't', tool: 'x', status: 'claimed"]; click' as never }],
    });
    expect(text).not.toContain('click');
    expect(text).not.toContain('evil');
    expect(text).toContain('"unknown a"');
    expect(text).toContain('intent b unknown');
  });
});
