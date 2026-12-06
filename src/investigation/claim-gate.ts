/**
 * Governance check that runs before a worker may claim an intent.
 *
 * Order, all fail closed:
 *   1. The intent's target must be in the mission's authorized scope.
 *   2. The intent's tool goes through the existing RiskTierGate
 *      (low: allow, med: scope check, high or unknown: approval needed).
 *   3. Approval needed goes to the HITL gate. No HITL gate, a denial,
 *      a timeout or an error all refuse the claim.
 *
 * This composes the existing controls. It does not replace or loosen them.
 */

import type { HITLGateManager } from '../governance/hitl.js';
import { RiskTierGate, type RiskTier } from '../governance/risk-tiers.js';
import { isTargetInAuthorizedScope } from '../governance/scope-match.js';

export interface ClaimRequest {
  missionId: string;
  intentId: string;
  worker: string;
  /** Operator archetype shown to the human on an approval request. */
  workerArchetype?: string;
  target: string;
  tool: string;
}

export interface ClaimDecision {
  allowed: boolean;
  tier: RiskTier;
  /** True when a human approved a high-tier claim through HITL. */
  humanApproved: boolean;
  reason?: string;
}

export interface ClaimGateOptions {
  /** The mission's authorized scope patterns (see isTargetInAuthorizedScope). */
  scope: readonly string[];
  /** Risk-tier gate. Defaults to one seeded with `scope`. */
  riskTiers?: RiskTierGate;
  /** Human approval for high-tier claims. Without it, high-tier claims are refused. */
  hitl?: HITLGateManager;
}

export class ClaimGate {
  private readonly scope: readonly string[];
  private readonly riskTiers: RiskTierGate;
  private readonly hitl?: HITLGateManager;

  constructor(options: ClaimGateOptions) {
    this.scope = [...options.scope];
    this.riskTiers = options.riskTiers ?? new RiskTierGate([...options.scope]);
    this.hitl = options.hitl;
  }

  /** True when `target` is inside the mission scope. Used at proposal time too. */
  inScope(target: string): boolean {
    return typeof target === 'string' && target.trim() !== '' && isTargetInAuthorizedScope(target, this.scope);
  }

  tierFor(tool: string): RiskTier {
    return this.riskTiers.getToolTier(tool);
  }

  async check(request: ClaimRequest): Promise<ClaimDecision> {
    const tier = this.tierFor(request.tool);
    const deny = (reason: string): ClaimDecision => ({ allowed: false, tier, humanApproved: false, reason });

    if (!request.worker || !request.tool) {
      return deny('claim needs a worker and a tool');
    }
    if (!this.inScope(request.target)) {
      return deny(`target "${request.target}" not in authorized scope`);
    }

    let gate;
    try {
      gate = await this.riskTiers.checkGate(request.tool, request.target);
    } catch {
      return deny('risk-tier gate failed');
    }
    if (gate.allowed) {
      return { allowed: true, tier: gate.tier, humanApproved: false };
    }
    if (!gate.requiresApproval) {
      return { allowed: false, tier: gate.tier, humanApproved: false, reason: gate.reason ?? 'risk-tier gate refused' };
    }
    if (!this.hitl) {
      return { allowed: false, tier: gate.tier, humanApproved: false, reason: 'APPROVAL_NEEDED: no HITL gate configured' };
    }

    let approved = false;
    try {
      approved = await this.hitl.requestApproval(
        request.worker,
        request.workerArchetype ?? 'board-worker',
        request.tool,
        `Claim intent ${request.intentId} in mission ${request.missionId}: ${request.tool} against ${request.target}`,
        gate.tier,
      );
    } catch {
      approved = false;
    }
    return approved
      ? { allowed: true, tier: gate.tier, humanApproved: true }
      : { allowed: false, tier: gate.tier, humanApproved: false, reason: 'HITL: approval denied' };
  }
}
