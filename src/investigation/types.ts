export type InvestigationKind = 'goal' | 'intent' | 'fact' | 'finding' | 'hint';

export type InvestigationEdgeKind = 'spawns' | 'yields' | 'derived_from' | 'proves' | 'informs';

/**
 * Where a node's content came from. Set by the board from the authenticated
 * principal and the node kind, never from input.
 * - operator_human: typed by a human operator (goals, hints, human intents)
 * - llm_worker: produced by an automated worker (worker intents, finding links)
 * - tool: derived from tool output about the target (facts)
 * - system: produced by the board itself
 */
export type NodeOrigin = 'operator_human' | 'llm_worker' | 'tool' | 'system';

/** tainted = must be treated as untrusted data; trusted = human-originated and untouched by tainted input. */
export type NodeTaint = 'trusted' | 'tainted';

export interface InvestigationNode {
  id: string;
  kind: InvestigationKind;
  ref?: string;
  /** Set on every board node. */
  origin?: NodeOrigin;
  /** Set on every board node. */
  taint?: NodeTaint;
  /** Free text for the node. Hints always carry it. */
  label?: string;
  /** Who added the node. Hints always carry it (a human operator id). */
  creator?: string;
  /** ISO-8601 creation time. Hints always carry it. */
  createdAt?: string;
}

export interface InvestigationEdge {
  from: string;
  to: string;
  kind: InvestigationEdgeKind;
}

export interface InvestigationAnchor {
  nodeId: string;
  assetId: string;
}

/** Optional fields when adding a node. `id` is only for replaying a saved board. */
export interface InvestigationNodeOptions {
  id?: string;
  origin?: NodeOrigin;
  taint?: NodeTaint;
  label?: string;
  creator?: string;
  createdAt?: string;
}

/** A hint is human judgment added at any time. It never blocks a claim or a lease. */
export interface InvestigationHintInput {
  creator: string;
  text: string;
  /** Optional node the hint is about. Draws an `informs` edge from the hint to it. */
  about?: string;
  createdAt?: string;
}
