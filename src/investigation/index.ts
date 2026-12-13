/**
 * Per-mission lineage. Stores finding id strings. It does not write the evidence vault.
 */

import { randomUUID } from 'node:crypto';
import type {
  InvestigationAnchor,
  InvestigationEdge,
  InvestigationEdgeKind,
  InvestigationHintInput,
  InvestigationKind,
  InvestigationNode,
  InvestigationNodeOptions,
} from './types.js';

type KindSet = ReadonlySet<InvestigationKind>;

const LEGAL: Record<InvestigationEdgeKind, [KindSet, KindSet]> = {
  spawns: [new Set(['goal']), new Set(['intent'])],
  yields: [new Set(['intent']), new Set(['fact'])],
  derived_from: [new Set(['fact']), new Set(['intent'])],
  proves: [new Set(['intent']), new Set(['finding'])],
  informs: [new Set(['hint']), new Set(['goal', 'intent', 'fact', 'finding'])],
};

const KINDS: KindSet = new Set(['goal', 'intent', 'fact', 'finding', 'hint']);

/** Upper bound on hint text, so one paste cannot flood every later reader. */
export const MAX_HINT_LENGTH = 4000;

const ANCHORABLE: ReadonlySet<InvestigationKind> = new Set(['intent', 'fact', 'finding']);

export class InvestigationGraph {
  private readonly nodes = new Map<string, InvestigationNode>();
  private readonly edges: InvestigationEdge[] = [];
  private readonly anchors: InvestigationAnchor[] = [];
  private readonly knownAssets: ReadonlySet<string>;

  constructor(assetIds: readonly string[]) {
    this.knownAssets = new Set(assetIds);
  }

  addNode(kind: InvestigationKind, ref?: string, options: InvestigationNodeOptions = {}): InvestigationNode {
    if (!KINDS.has(kind)) {
      throw new Error(`unknown node kind ${String(kind)}`);
    }
    if (kind === 'hint') {
      throw new Error('use addHint for hint nodes');
    }
    return this.insert({ kind, ref, ...options });
  }

  /**
   * Adds human judgment at any time. Hints do not take a lease and are never
   * blocked by one, so a human can steer a mission while workers hold claims.
   */
  addHint(input: InvestigationHintInput): InvestigationNode {
    const creator = input.creator?.trim();
    const text = input.text?.trim();
    if (!creator) throw new Error('hint needs a creator');
    if (!text) throw new Error('hint needs text');
    if (text.length > MAX_HINT_LENGTH) throw new Error('hint text too long');
    if (input.about !== undefined) {
      const target = this.nodes.get(input.about);
      if (!target || !LEGAL.informs[1].has(target.kind)) {
        throw new Error('hint target rejected');
      }
    }
    const node = this.insert({
      kind: 'hint',
      label: text,
      creator,
      createdAt: input.createdAt ?? new Date().toISOString(),
    });
    if (input.about !== undefined) {
      this.link(node.id, input.about, 'informs');
    }
    return node;
  }

  /** Replays a saved node with its original id. Used only by the board journal. */
  restoreNode(node: InvestigationNode): InvestigationNode {
    if (!KINDS.has(node.kind)) throw new Error(`unknown node kind ${String(node.kind)}`);
    if (node.kind === 'hint' && (!node.creator || !node.label || !node.createdAt)) {
      throw new Error('hint needs a creator, text and time');
    }
    const { kind, ...rest } = node;
    return this.insert({ kind, ...rest });
  }

  getNode(id: string): InvestigationNode | undefined {
    const node = this.nodes.get(id);
    return node ? { ...node } : undefined;
  }

  listNodes(kind?: InvestigationKind): InvestigationNode[] {
    return [...this.nodes.values()].filter((node) => !kind || node.kind === kind).map((node) => ({ ...node }));
  }

  listHints(): InvestigationNode[] {
    return this.listNodes('hint');
  }

  private insert(fields: Omit<InvestigationNode, 'id'> & { id?: string }): InvestigationNode {
    const id = fields.id ?? randomUUID();
    if (!id || this.nodes.has(id)) {
      throw new Error('duplicate node id');
    }
    const node: InvestigationNode = { id, kind: fields.kind };
    if (fields.ref !== undefined) node.ref = fields.ref;
    if (fields.label !== undefined) node.label = fields.label;
    if (fields.creator !== undefined) node.creator = fields.creator;
    if (fields.createdAt !== undefined) node.createdAt = fields.createdAt;
    if (fields.origin !== undefined) node.origin = fields.origin;
    if (fields.taint !== undefined) node.taint = fields.taint;
    this.nodes.set(id, node);
    return { ...node };
  }

  link(from: string, to: string, kind: InvestigationEdgeKind): InvestigationEdge {
    const source = this.nodes.get(from);
    const target = this.nodes.get(to);
    const legal = LEGAL[kind];
    if (!legal || !source || !target || !legal[0].has(source.kind) || !legal[1].has(target.kind)) {
      throw new Error(`illegal ${kind} edge`);
    }
    const edge: InvestigationEdge = { from, to, kind };
    this.edges.push(edge);
    return { ...edge };
  }

  anchor(nodeId: string, assetId: string): InvestigationAnchor {
    const node = this.nodes.get(nodeId);
    if (!node || !ANCHORABLE.has(node.kind) || !this.knownAssets.has(assetId)) {
      throw new Error('anchor rejected');
    }
    const pair: InvestigationAnchor = { nodeId, assetId };
    this.anchors.push(pair);
    return { ...pair };
  }

  listEdges(): InvestigationEdge[] {
    return this.edges.map((edge) => ({ ...edge }));
  }

  listAnchors(): InvestigationAnchor[] {
    return this.anchors.map((anchor) => ({ ...anchor }));
  }
}

export type {
  InvestigationAnchor,
  InvestigationEdge,
  InvestigationEdgeKind,
  InvestigationHintInput,
  InvestigationKind,
  InvestigationNode,
  InvestigationNodeOptions,
  NodeOrigin,
  NodeTaint,
} from './types.js';
