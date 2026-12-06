/**
 * Board journal records. Every accepted board mutation becomes one event,
 * and replaying the events in order rebuilds the board. Free text in an
 * event has already passed the board's content gate.
 */

import type { RiskTier } from '../governance/risk-tiers.js';
import type { InvestigationEdgeKind } from './types.js';

export const BOARD_EVENT_VERSION = 1;

interface Base {
  v: typeof BOARD_EVENT_VERSION;
  seq: number;
  at: string;
  missionId: string;
}

export type BoardEventBody =
  | { type: 'goal_added'; nodeId: string; author: string; text: string }
  | {
      type: 'intent_proposed';
      nodeId: string;
      author: string;
      text: string;
      target: string;
      tool: string;
      from: { nodeId: string; edge: Extract<InvestigationEdgeKind, 'spawns' | 'derived_from'> }[];
    }
  | { type: 'intent_claimed'; intentId: string; worker: string; tier: RiskTier; humanApproved: boolean }
  | { type: 'intent_released'; intentId: string; worker: string }
  | { type: 'intent_expired'; intentId: string; worker: string }
  | { type: 'intent_concluded'; intentId: string; worker: string }
  | { type: 'fact_recorded'; nodeId: string; intentId: string; author: string; text: string }
  | { type: 'finding_linked'; nodeId: string; intentId: string; author: string; findingRef: string }
  | { type: 'hint_added'; nodeId: string; creator: string; text: string; about?: string }
  | { type: 'anchor_added'; nodeId: string; assetId: string; author: string }
  | { type: 'reason_acquired'; worker: string }
  | { type: 'reason_released'; worker: string }
  | { type: 'reason_expired'; worker: string }
  | { type: 'leases_dropped_on_open'; intentIds: string[] }
  | { type: 'board_opened_ungated' };

export type BoardEvent = Base & BoardEventBody;

export type BoardEventType = BoardEvent['type'];

export const BOARD_EVENT_TYPES: ReadonlySet<BoardEventType> = new Set<BoardEventType>([
  'goal_added',
  'intent_proposed',
  'intent_claimed',
  'intent_released',
  'intent_expired',
  'intent_concluded',
  'fact_recorded',
  'finding_linked',
  'hint_added',
  'anchor_added',
  'reason_acquired',
  'reason_released',
  'reason_expired',
  'leases_dropped_on_open',
  'board_opened_ungated',
]);
