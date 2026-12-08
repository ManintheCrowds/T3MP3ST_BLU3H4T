/**
 * T3MP3ST BLU3H4T — Risk Tier Classification & Gate Enforcement
 *
 * Replaces Tempest's flat "authorized use only" model with graduated
 * access control aligned to the org-intent hard boundaries.
 *
 * Tier mapping:
 *   Low  — passive/read-only tools, no gate
 *   Med  — active network probes, scope-check gate
 *   High — exploitation/credential tools, APPROVAL_NEEDED gate
 */

import { EventEmitter } from 'eventemitter3';
import { isTargetInAuthorizedScope } from './scope-match.js';

// =============================================================================
// TYPES
// =============================================================================

export type RiskTier = 'low' | 'med' | 'high';

export interface RiskGateResult {
  allowed: boolean;
  tier: RiskTier;
  reason?: string;
  requiresApproval: boolean;
}

export interface RiskTierEvents {
  'gate:passed': { tool: string; tier: RiskTier };
  'gate:blocked': { tool: string; tier: RiskTier; reason: string };
  'gate:approval_needed': { tool: string; tier: RiskTier; action: string };
}

export interface AuditEntry {
  timestamp: string;
  tool: string;
  tier: RiskTier;
  action: string;
  outcome: 'allowed' | 'blocked' | 'pending_approval';
  scope?: string;
}

// =============================================================================
// TOOL RISK CLASSIFICATION
// =============================================================================

const TOOL_RISK_MAP: Record<string, RiskTier> = {
  // Low tier — passive, read-only, no network modification
  dns_lookup: 'low',
  whois_lookup: 'low',
  header_analysis: 'low',
  technology_detect: 'low',
  base64_decode: 'low',
  jwt_decode: 'low',
  ssl_scan: 'low',
  reverse_dns: 'low',
  csp_analysis: 'low',

  // Med tier — active network probes, requires scope check
  port_scan: 'med',
  subdomain_enum: 'med',
  dir_bruteforce: 'med',
  http_request: 'med',
  nmap_scan: 'med',
  cors_check: 'med',
  http_methods_test: 'med',
  api_endpoint_discovery: 'med',
  nuclei_scan: 'med',

  // High tier — exploitation/credential tools, requires human approval
  xss_scan: 'high',
  sqli_scan: 'high',
  ssti_test: 'high',
  lfi_test: 'high',
  password_spray: 'high',
  hash_crack: 'high',
  open_redirect_test: 'high',
  ffuf_fuzz: 'high',
};

// =============================================================================
// RISK TIER GATE
// =============================================================================

export class RiskTierGate extends EventEmitter<RiskTierEvents> {
  private authorizedScope: Set<string> = new Set();
  private auditLog: AuditEntry[] = [];
  private pendingApprovals: Map<string, { resolve: (approved: boolean) => void }> = new Map();

  constructor(initialScope?: string[]) {
    super();
    if (initialScope) {
      initialScope.forEach((s) => this.authorizedScope.add(s));
    }
  }

  // ── Cross-PR merge note (Auditor r3-L4) ─────────────────────────────────
  // PR #10 (merge-tools, 5a87b1e8) adds an `isRegisteredTool` helper in this
  // same file. #11 rewrote `getToolTier` (own-keys-only lookup, unknown tools
  // -> 'high'). A local merge of #10 and #11 has exactly ONE textual conflict,
  // here in risk-tiers.ts: keep both symbols (getToolTier and isRegisteredTool);
  // they do not interact. After that, tsc is clean.
  //
  // #10 also carries `it.fails('pending #9 M8: poolScopeCheck itself rejects …')`.
  // #11 ships the M8 fix, so once both are in the tree that assertion PASSES and
  // vitest's `it.fails` then reports it as a FAILURE (1,487/1,488). Whichever of
  // #10/#11 merges SECOND must drop that `.fails` marker (turn it into a normal
  // passing `it(...)`). Do NOT merge #10 as part of #11, and do not delete #10's
  // test here. #10 alone is still green (43 passed + 1 expected fail).
  // ────────────────────────────────────────────────────────────────────────
  getToolTier(toolName: string): RiskTier {
    // Own keys only: "constructor", "toString" or "__proto__" must not resolve
    // to an Object.prototype member. Unknown tools are high tier.
    if (typeof toolName !== 'string' || !Object.hasOwn(TOOL_RISK_MAP, toolName)) return 'high';
    const tier = TOOL_RISK_MAP[toolName];
    return tier === 'low' || tier === 'med' || tier === 'high' ? tier : 'high';
  }

  addToScope(target: string): void {
    this.authorizedScope.add(target);
  }

  removeFromScope(target: string): void {
    this.authorizedScope.delete(target);
  }

  getAuthorizedScope(): string[] {
    return Array.from(this.authorizedScope);
  }

  isInScope(target: string): boolean {
    return isTargetInAuthorizedScope(target, this.getAuthorizedScope());
  }

  async checkGate(toolName: string, targetAddress?: string): Promise<RiskGateResult> {
    const tier = this.getToolTier(toolName);

    switch (tier) {
      case 'low': {
        this.logAudit(toolName, tier, 'execute', 'allowed');
        this.emit('gate:passed', { tool: toolName, tier });
        return { allowed: true, tier, requiresApproval: false };
      }

      case 'med': {
        if (targetAddress && !this.isInScope(targetAddress)) {
          const reason = `Target "${targetAddress}" not in authorized scope`;
          this.logAudit(toolName, tier, `scope-check: ${targetAddress}`, 'blocked');
          this.emit('gate:blocked', { tool: toolName, tier, reason });
          return { allowed: false, tier, reason, requiresApproval: false };
        }
        this.logAudit(toolName, tier, 'execute', 'allowed');
        this.emit('gate:passed', { tool: toolName, tier });
        return { allowed: true, tier, requiresApproval: false };
      }

      case 'high': {
        this.logAudit(toolName, tier, 'execute', 'pending_approval');
        this.emit('gate:approval_needed', {
          tool: toolName,
          tier,
          action: `Execute ${toolName}${targetAddress ? ` against ${targetAddress}` : ''}`,
        });
        return { allowed: false, tier, requiresApproval: true, reason: 'APPROVAL_NEEDED' };
      }

      default: {
        const _exhaustive: never = tier;
        return _exhaustive;
      }
    }
  }

  approveExecution(toolName: string): void {
    const pending = this.pendingApprovals.get(toolName);
    if (pending) {
      pending.resolve(true);
      this.pendingApprovals.delete(toolName);
    }
  }

  denyExecution(toolName: string): void {
    const pending = this.pendingApprovals.get(toolName);
    if (pending) {
      pending.resolve(false);
      this.pendingApprovals.delete(toolName);
    }
  }

  getAuditLog(): readonly AuditEntry[] {
    return this.auditLog;
  }

  private logAudit(tool: string, tier: RiskTier, action: string, outcome: AuditEntry['outcome'], scope?: string): void {
    this.auditLog.push({
      timestamp: new Date().toISOString(),
      tool,
      tier,
      action,
      outcome,
      scope,
    });
  }
}

export function createRiskTierGate(scope?: string[]): RiskTierGate {
  return new RiskTierGate(scope);
}
