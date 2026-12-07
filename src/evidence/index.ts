/**
 * T3MP3ST Evidence Vault
 *
 * Manages findings, credentials, and evidence chain of custody.
 */

import { EventEmitter } from 'eventemitter3';
import { randomUUID } from 'crypto';
import type {
  Finding,
  Credential,
  Evidence,
  Severity,
  Vulnerability,
} from '../types/index.js';
import { KillChainPhase } from '../types/index.js';
import { gateLiveFinding } from './gate.js';
import { quoteMatches } from './quote-gate.js';
import { createSCPClient, type SCPClient } from '../governance/scp-client.js';

// =============================================================================
// CREDENTIAL REDACTION — secrets NEVER leave the process in an API/LLM output
// =============================================================================

/** A credential shaped for output: the raw `secret` is stripped, replaced by a boolean
 *  flag that it was captured. Mirrors the repo's redaction posture (secrets are summarized,
 *  never copied into responses/prompts). */
export type RedactedCredential = Omit<Credential, 'secret'> & { secretCaptured: boolean };

/** Strip the raw secret from a credential for any outward-facing surface (API responses,
 *  reports). Keeps all non-sensitive metadata + a `secretCaptured` flag; never the value. */
export function redactCredential(c: Credential): RedactedCredential {
  const { secret, ...rest } = c;
  return { ...rest, secretCaptured: Boolean(secret) };
}

// =============================================================================
// EVENTS
// =============================================================================

export interface EvidenceVaultEvents {
  'finding:added': Finding;
  'finding:updated': Finding;
  'finding:verified': Finding;
  'finding:gate-blocked': Finding;
  // Only identifiers and a length leave on a block, never the blocked text itself (TW L2).
  'finding:scp_blocked': { id: string; tier: string; length: number };
  // A structured field (severity, phase, cvss, a timestamp, targetId, operatorId) failed validation. Names the field, never its value.
  'finding:invalid_field': { id: string; field: string };
  'evidence:scp_blocked': { findingId: string; tier: string; contentLength: number };
  'credential:scp_blocked': { credentialId: string; tier: string };
  'credential:added': Credential;
  'credential:validated': Credential;
  'evidence:added': { findingId: string; evidence: Evidence };
}

// =============================================================================
// SEVERITY SCORING
// =============================================================================

export const SEVERITY_SCORES: Record<Severity, number> = {
  critical: 10,
  high: 7.5,
  medium: 5,
  low: 2.5,
  info: 0,
};

export function cvssToSeverity(cvss: number): Severity {
  if (cvss >= 9.0) return 'critical';
  if (cvss >= 7.0) return 'high';
  if (cvss >= 4.0) return 'medium';
  if (cvss >= 0.1) return 'low';
  return 'info';
}

const EVIDENCE_TYPES = new Set<Evidence['type']>([
  'screenshot', 'log', 'request', 'response', 'file', 'command', 'output',
]);

function parseScpJson(content: string): Record<string, unknown> | undefined {
  try {
    const parsed: unknown = JSON.parse(content);
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return undefined;
    }
    return parsed as Record<string, unknown>;
  } catch {
    return undefined;
  }
}

const isStringArray = (v: unknown): v is string[] => Array.isArray(v) && v.every((x) => typeof x === 'string');

const SEVERITIES: ReadonlySet<string> = new Set(['critical', 'high', 'medium', 'low', 'info']);
const PHASES: ReadonlySet<string> = new Set(Object.values(KillChainPhase));
/** Target ids: hostnames, IPv4/IPv6 literals, CIDR and short ids. No whitespace, quotes or control characters. */
const TARGET_ID_RE = /^[A-Za-z0-9[][A-Za-z0-9._:/%[\]-]{0,254}$/;
/** Operator ids: the same identity grammar the investigation board uses. */
const OPERATOR_ID_RE = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$/;
const FINDING_ID_RE = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/;
/** Per-text-field cap, applied before any SCP scan so an oversized field cannot stall the client (TW r3-N1 / Auditor r3-H2). */
export const FINDING_MAX_TEXT_CHARS = 65_536;
const MAX_EPOCH_MS = 8.64e15;

const isEpochMs = (v: unknown): boolean => typeof v === 'number' && Number.isSafeInteger(v) && v >= 0 && v <= MAX_EPOCH_MS;

/**
 * Validates the structured (non-text) fields of a finding or of an update:
 * severity and phase are closed sets, cvss is a number from 0 to 10,
 * timestamps are epoch milliseconds, and the target and operator ids match a
 * grammar. Free text is gated by SCP instead. Returns the name of the first
 * bad field, or undefined when every field that is present is valid (TW S5).
 */
export function invalidFindingField(f: Partial<Finding>): string | undefined {
  if (f.severity !== undefined && !(typeof f.severity === 'string' && SEVERITIES.has(f.severity))) return 'severity';
  if (f.phase !== undefined && !(typeof f.phase === 'string' && PHASES.has(f.phase))) return 'phase';
  if (f.cvss !== undefined && !(typeof f.cvss === 'number' && Number.isFinite(f.cvss) && f.cvss >= 0 && f.cvss <= 10)) return 'cvss';
  for (const key of ['discoveredAt', 'verifiedAt', 'exploitedAt'] as const) {
    if (f[key] !== undefined && !isEpochMs(f[key])) return key;
  }
  if (f.targetId !== undefined && !(typeof f.targetId === 'string' && TARGET_ID_RE.test(f.targetId))) return 'targetId';
  if (f.operatorId !== undefined && !(typeof f.operatorId === 'string' && OPERATOR_ID_RE.test(f.operatorId))) return 'operatorId';
  if (f.id !== undefined && !(typeof f.id === 'string' && FINDING_ID_RE.test(f.id))) return 'id';
  for (const key of ['title', 'description', 'remediation'] as const) {
    if (f[key] !== undefined && typeof f[key] !== 'string') return key;
    if (typeof f[key] === 'string' && (f[key] as string).length > FINDING_MAX_TEXT_CHARS) return key;
  }
  for (const key of ['references', 'cve', 'cwe'] as const) {
    const v = f[key];
    if (Array.isArray(v) && v.some((x) => typeof x === 'string' && x.length > FINDING_MAX_TEXT_CHARS)) return key;
  }
  return undefined;
}

/** Every free-text field of a finding that can carry target-derived text. All of it is gated. */
function findingTextFields(f: Partial<Finding>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  if (f.title !== undefined) out.title = f.title;
  if (f.targetId !== undefined) out.targetId = f.targetId; // already grammar-checked; scanned as well
  if (f.operatorId !== undefined) out.operatorId = f.operatorId;
  if (f.description !== undefined) out.description = f.description;
  if (f.remediation !== undefined) out.remediation = f.remediation;
  if (f.references !== undefined) out.references = f.references;
  if (f.cve !== undefined) out.cve = f.cve;
  if (f.cwe !== undefined) out.cwe = f.cwe;
  if (f.evidence !== undefined) out.evidence = f.evidence;
  return out;
}

function applySanitizedFindingFields(finding: Partial<Finding>, sanitized: Record<string, unknown>): void {
  if (typeof sanitized.title === 'string') finding.title = sanitized.title;
  if (typeof sanitized.description === 'string') finding.description = sanitized.description;
  if (typeof sanitized.remediation === 'string') finding.remediation = sanitized.remediation;
  if (isStringArray(sanitized.references)) finding.references = sanitized.references;
  if (isStringArray(sanitized.cve)) finding.cve = sanitized.cve;
  if (isStringArray(sanitized.cwe)) finding.cwe = sanitized.cwe;
  if (Array.isArray(sanitized.evidence) && finding.evidence && sanitized.evidence.length === finding.evidence.length) {
    finding.evidence.forEach((ev, i) => {
      const s = (sanitized.evidence as unknown[])[i];
      if (s && typeof s === 'object') applySanitizedEvidenceFields(ev, s as Record<string, unknown>);
    });
  }
}

/** Fields updateFinding may change. Identity, provenance and verification fields are not updatable. */
const UPDATABLE_FINDING_FIELDS = new Set<keyof Finding>(['title', 'description', 'severity', 'cvss', 'cve', 'cwe', 'remediation', 'references', 'exploitedAt']);

function applySanitizedEvidenceFields(evidence: Evidence, sanitized: Record<string, unknown>): void {
  if (typeof sanitized.type === 'string' && EVIDENCE_TYPES.has(sanitized.type as Evidence['type'])) {
    evidence.type = sanitized.type as Evidence['type'];
  }
  if (typeof sanitized.content === 'string') evidence.content = sanitized.content;
  if (typeof sanitized.timestamp === 'number') evidence.timestamp = sanitized.timestamp;
  if (
    sanitized.metadata !== undefined
    && sanitized.metadata !== null
    && typeof sanitized.metadata === 'object'
    && !Array.isArray(sanitized.metadata)
  ) {
    evidence.metadata = sanitized.metadata as Record<string, unknown>;
  }
}

// =============================================================================
// EVIDENCE VAULT
// =============================================================================

export class EvidenceVault extends EventEmitter<EvidenceVaultEvents> {
  private findings: Map<string, Finding> = new Map();
  private credentials: Map<string, Credential> = new Map();
  /** Never unset: a vault with no client configured still gates with a default (enabled) SCP client. */
  private scp: SCPClient = createSCPClient();

  setSCPClient(scp: SCPClient): void {
    if (!scp) throw new Error('EvidenceVault needs an SCP client');
    // No gate off switch: refuse a disabled client (TW M6 / Auditor M1, FC16).
    if (typeof scp.isEnabled === 'function' && !scp.isEnabled()) {
      throw new Error('EvidenceVault refuses a disabled SCP client');
    }
    this.scp = scp;
  }

  /** Gates every free-text field of a (partial) finding. Returns false if SCP blocked it. */
  private async gateFindingText(target: Partial<Finding>): Promise<boolean> {
    const fields = findingTextFields(target);
    if (Object.keys(fields).length === 0) return true;
    const scpResult = await this.scp.runPipeline(JSON.stringify(fields), 'state');
    if (scpResult.action === 'blocked') return false;
    if (scpResult.action === 'sanitized') {
      const sanitized = parseScpJson(scpResult.content);
      if (!sanitized) return false;
      applySanitizedFindingFields(target, sanitized);
    }
    return true;
  }

  /**
   * Add a finding (SCP-gated: content is inspected before persistence)
   */
  async addFinding(finding: Finding): Promise<Finding | undefined> {
    if (!finding.id) {
      finding.id = randomUUID();
    }

    const invalid = invalidFindingField(finding);
    if (invalid) {
      this.emit('finding:invalid_field', { id: String(finding.id ?? ''), field: invalid });
      return undefined;
    }
    if (!(await this.gateFindingText(finding))) {
      this.emit('finding:scp_blocked', { id: finding.id ?? '', tier: 'injection', length: (finding.description ?? '').length });
      return undefined;
    }

    this.findings.set(finding.id, finding);
    this.emit('finding:added', finding);
    return finding;
  }

  /**
   * Update a finding (SCP-gated). Only UPDATABLE_FINDING_FIELDS are applied;
   * id, target, operator, evidence (use addEvidence) and verification fields
   * are ignored. Text fields pass SCP first; a block changes nothing.
   */
  async updateFinding(findingId: string, updates: Partial<Finding>): Promise<Finding | undefined> {
    const finding = this.findings.get(findingId);
    if (!finding) return undefined;
    const picked: Partial<Finding> = {};
    for (const [key, value] of Object.entries({ ...updates })) {
      if (UPDATABLE_FINDING_FIELDS.has(key as keyof Finding) && value !== undefined) {
        (picked as Record<string, unknown>)[key] = structuredClone(value);
      }
    }
    const invalid = invalidFindingField(picked);
    if (invalid) {
      this.emit('finding:invalid_field', { id: finding.id, field: invalid });
      return undefined; // nothing is applied
    }
    if (!(await this.gateFindingText(picked))) {
      this.emit('finding:scp_blocked', { id: finding.id ?? '', tier: 'injection', length: (finding.description ?? '').length });
      return undefined;
    }
    Object.assign(finding, picked);
    this.emit('finding:updated', finding);
    return finding;
  }

  /**
   * Verify a finding — through the honesty gate. A finding is marked verified ONLY
   * if it passes the live verification gate (real tool-output provenance). Otherwise
   * it is left UNVERIFIED with the gate's reasons recorded — the gate is the door.
   */
  verifyFinding(findingId: string, quote: string): Finding | undefined {
    const finding = this.findings.get(findingId);
    if (!finding) return finding;
    const gate = gateLiveFinding(finding);
    const quoteGate = gate.passed ? quoteMatches(finding.evidence, quote) : { passed: false, reasons: [] as string[] };
    const reasons = gate.passed ? [...gate.reasons, ...quoteGate.reasons] : gate.reasons;
    const passed = gate.passed && quoteGate.passed;
    finding.verifyGate = { passed, provenance: gate.provenance, reasons, checkedAt: gate.checkedAt };
    if (passed) {
      finding.verifiedAt = Date.now();
      this.emit('finding:verified', finding);
    } else {
      delete finding.verifiedAt;
      this.emit('finding:gate-blocked', finding);
    }
    return finding;
  }

  /**
   * Add evidence to a finding (SCP-gated: content is inspected before persistence)
   */
  async addEvidence(findingId: string, evidence: Evidence): Promise<Finding | undefined> {
    const finding = this.findings.get(findingId);
    if (!finding) {
      return undefined;
    }

    {
      const scpResult = await this.scp.runPipeline(JSON.stringify(evidence), 'state');
      if (scpResult.action === 'blocked') {
        this.emit('evidence:scp_blocked', {
          findingId,
          tier: scpResult.tier,
          contentLength: JSON.stringify(evidence).length,
        });
        return undefined;
      }
      if (scpResult.action === 'sanitized') {
        const sanitized = parseScpJson(scpResult.content);
        if (!sanitized) {
          this.emit('evidence:scp_blocked', {
            findingId,
            tier: scpResult.tier,
            contentLength: JSON.stringify(evidence).length,
          });
          return undefined;
        }
        applySanitizedEvidenceFields(evidence, sanitized);
      }
    }

    finding.evidence.push(evidence);
    this.emit('evidence:added', { findingId, evidence });
    return finding;
  }

  /**
   * Get a finding by ID
   */
  getFinding(findingId: string): Finding | undefined {
    return this.findings.get(findingId);
  }

  /**
   * Get all findings
   */
  getAllFindings(): Finding[] {
    return Array.from(this.findings.values());
  }

  /**
   * Get findings by severity
   */
  getFindingsBySeverity(severity: Severity): Finding[] {
    return this.getAllFindings().filter(f => f.severity === severity);
  }

  /**
   * Get findings by target
   */
  getFindingsByTarget(targetId: string): Finding[] {
    return this.getAllFindings().filter(f => f.targetId === targetId);
  }

  /**
   * Get findings by operator
   */
  getFindingsByOperator(operatorId: string): Finding[] {
    return this.getAllFindings().filter(f => f.operatorId === operatorId);
  }

  /**
   * Get verified findings
   */
  getVerifiedFindings(): Finding[] {
    return this.getAllFindings().filter(f => f.verifiedAt !== undefined);
  }

  /**
   * Add a credential (SCP-gated: source field is inspected before persistence)
   */
  async addCredential(credential: Credential): Promise<Credential | undefined> {
    if (!credential.id) {
      credential.id = randomUUID();
    }

    if (this.scp) {
      const masked = await this.scp.maskSecrets(credential.source);
      const inspection = await this.scp.inspectContent(masked);
      if (inspection.tier === 'injection') {
        this.emit('credential:scp_blocked', { credentialId: credential.id, tier: inspection.tier });
        return undefined;
      }
      credential.source = masked;
    }

    this.credentials.set(credential.id, credential);
    this.emit('credential:added', credential);
    return credential;
  }

  /**
   * Validate a credential
   */
  validateCredential(credentialId: string): Credential | undefined {
    const credential = this.credentials.get(credentialId);
    if (credential) {
      credential.validatedAt = Date.now();
      this.emit('credential:validated', credential);
    }
    return credential;
  }

  /**
   * Get a credential by ID
   */
  getCredential(credentialId: string): Credential | undefined {
    return this.credentials.get(credentialId);
  }

  /**
   * Get all credentials
   */
  getAllCredentials(): Credential[] {
    return Array.from(this.credentials.values());
  }

  /**
   * Get credentials by type
   */
  getCredentialsByType(type: Credential['type']): Credential[] {
    return this.getAllCredentials().filter(c => c.type === type);
  }

  /**
   * Get credentials by target
   */
  getCredentialsByTarget(targetId: string): Credential[] {
    return this.getAllCredentials().filter(c => c.targetId === targetId);
  }

  /**
   * Get vault statistics
   */
  getStats(): {
    totalFindings: number;
    verifiedFindings: number;
    bySeverity: Record<Severity, number>;
    totalCredentials: number;
    validatedCredentials: number;
    riskScore: number;
  } {
    const findings = this.getAllFindings();
    const credentials = this.getAllCredentials();

    const bySeverity: Record<Severity, number> = {
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      info: 0,
    };

    let riskScore = 0;
    for (const finding of findings) {
      bySeverity[finding.severity]++;
      riskScore += SEVERITY_SCORES[finding.severity];
    }

    return {
      totalFindings: findings.length,
      verifiedFindings: findings.filter(f => f.verifiedAt !== undefined).length,
      bySeverity,
      totalCredentials: credentials.length,
      validatedCredentials: credentials.filter(c => c.validatedAt !== undefined).length,
      riskScore,
    };
  }

  /**
   * Export findings to JSON
   */
  exportFindings(): string {
    return JSON.stringify(this.getAllFindings(), null, 2);
  }

  /**
   * Clear the vault
   */
  clear(): void {
    this.findings.clear();
    this.credentials.clear();
  }
}

// =============================================================================
// FINDING FACTORIES
// =============================================================================

export function createFindingFromVuln(
  vuln: Vulnerability,
  targetId: string,
  operatorId: string,
  phase: Finding['phase']
): Finding {
  return {
    id: randomUUID(),
    title: vuln.name,
    description: vuln.description,
    severity: vuln.severity,
    targetId,
    operatorId,
    phase,
    cvss: vuln.cvss,
    cve: vuln.cve,
    cwe: vuln.cwe,
    evidence: [],
    references: vuln.references,
    discoveredAt: Date.now(),
  };
}

export function createMisconfigFinding(
  title: string,
  description: string,
  severity: Severity,
  targetId: string,
  operatorId: string,
  phase: Finding['phase'],
  evidence?: Evidence[]
): Finding {
  return {
    id: randomUUID(),
    title,
    description,
    severity,
    targetId,
    operatorId,
    phase,
    evidence: evidence || [],
    discoveredAt: Date.now(),
  };
}
