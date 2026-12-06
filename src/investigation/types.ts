export type InvestigationKind = 'goal' | 'intent' | 'fact' | 'finding' | 'hint';

export type InvestigationEdgeKind = 'spawns' | 'yields' | 'derived_from' | 'proves' | 'informs';

export interface InvestigationNode {
  id: string;
  kind: InvestigationKind;
  ref?: string;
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
