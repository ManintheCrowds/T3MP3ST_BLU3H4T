/**
 * In-memory containment ledger. Callers submit observations.
 * This module owns ids and dedupe. It does not replace Target or the attack graph.
 */

import { randomUUID } from 'node:crypto';
import { canonicalizeTarget, isTargetInAuthorizedScope, type CanonicalTarget } from '../governance/scope-match.js';
import type { AssetKind, AssetNode, AssetObservation } from './types.js';

const PARENT: Record<AssetKind, AssetKind | null> = {
  root: null,
  host: 'root',
  service: 'host',
  endpoint: 'service',
};

const SCOPED: ReadonlySet<AssetKind> = new Set(['host', 'service', 'endpoint']);

/**
 * The one stored spelling of a scoped asset name. The scope check and the
 * stored name come from the same parse, so a name that passes the check is
 * stored exactly as it was checked: case, a trailing dot, a soft hyphen, an
 * ideographic full stop, a default-less port or a URL wrapper no longer
 * make a second node for the same host.
 *   host:     the host alone (IPv6 without brackets)
 *   service:  host, plus the port when one was given
 *   endpoint: the full canonical form (path included)
 */
function storedName(kind: AssetKind, parsed: CanonicalTarget): string {
  if (parsed.kind === 'cidr' || parsed.kind === 'url') {
    return kind === 'host' && parsed.kind === 'url' ? parsed.host : parsed.canonical;
  }
  if (kind === 'host') return parsed.host;
  if (kind === 'service') {
    const host = parsed.kind === 'ip' && parsed.version === 6 ? `[${parsed.host}]` : parsed.host;
    return parsed.port ? `${host}:${parsed.port}` : host;
  }
  return parsed.canonical;
}

export class AssetGraph {
  private readonly nodes = new Map<string, AssetNode>();
  private readonly byKey = new Map<string, string>();

  constructor(private readonly scope: readonly string[]) {}

  list(): AssetNode[] {
    return [...this.nodes.values()].map((node) => ({ ...node }));
  }

  get(id: string): AssetNode | undefined {
    const node = this.nodes.get(id);
    return node ? { ...node } : undefined;
  }

  submit(observation: AssetObservation): AssetNode {
    let name = observation.name.trim().toLowerCase();
    if (!name) {
      throw new Error('asset name is empty');
    }
    if (SCOPED.has(observation.kind)) {
      // Fixed messages: the refused name is hostile input and is not echoed.
      const parsed = canonicalizeTarget(observation.name.trim());
      if (!parsed) throw new Error('asset name is not a valid target');
      if (!isTargetInAuthorizedScope(parsed.canonical, this.scope)) throw new Error('out of scope');
      name = storedName(observation.kind, parsed);
    }
    const expectedParent = PARENT[observation.kind];
    let parentId: string | undefined;
    if (expectedParent) {
      if (!observation.parentId || !this.nodes.has(observation.parentId)) {
        throw new Error(`missing ${expectedParent} parent`);
      }
      const parent = this.nodes.get(observation.parentId);
      if (!parent || parent.kind !== expectedParent) {
        throw new Error(`parent must be ${expectedParent}`);
      }
      parentId = parent.id;
    } else if (observation.parentId) {
      throw new Error('root cannot have a parent');
    }

    const key = `${observation.kind}|${name}|${parentId ?? ''}`;
    const existingId = this.byKey.get(key);
    if (existingId) {
      const existing = this.nodes.get(existingId);
      if (!existing) throw new Error('dedupe key missing node');
      return { ...existing };
    }

    const node: AssetNode = { id: randomUUID(), kind: observation.kind, name, parentId };
    this.nodes.set(node.id, node);
    this.byKey.set(key, node.id);
    return { ...node };
  }
}

export type { AssetKind, AssetNode, AssetObservation } from './types.js';
