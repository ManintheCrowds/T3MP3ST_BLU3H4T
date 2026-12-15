/**
 * T3MP3ST BLU3H4T — ARTEX operator-host check (pure classifier)
 *
 * Classifies a recorded snapshot of one host (listeners, processes,
 * containers and canned loopback HTTP responses) as KNOWN_SERVICE
 * (Harness Kanban), ARTEX_LIKELY, REVIEW or NO_LISTENER.
 *
 * The classifier does no I/O and opens no sockets. Collecting the snapshot
 * is a separate, manual, read-only step. Port numbers alone never decide a
 * verdict: Harness Kanban and the ARTEX console both default to 8787.
 *
 * Implemented from Threat Watch's spec (Dec 14, 2026); no ARTEX code, rule
 * text or prompts are used.
 */

export type HostVerdict = 'KNOWN_SERVICE' | 'ARTEX_LIKELY' | 'REVIEW' | 'NO_LISTENER';

export interface HttpSnapshot {
  status?: number;
  /** Parsed JSON body, when the response was JSON. */
  json?: unknown;
  /** Page <title>, for GET /. */
  title?: string;
  /** SHA-256 (hex, lowercase) of the response body, for /favicon.ico. */
  sha256?: string;
  error?: 'timeout' | 'refused' | 'error';
}

export interface ListenerSnapshot {
  address: string;
  port: number;
  pid?: number;
  processName?: string;
  commandLine?: string;
  cwd?: string;
  containerName?: string;
  image?: string;
  mounts?: string[];
  responses?: {
    health?: HttpSnapshot;
    apiHealth?: HttpSnapshot;
    root?: HttpSnapshot;
    favicon?: HttpSnapshot;
  };
}

export interface ProcessSnapshot {
  pid?: number;
  name?: string;
  commandLine?: string;
}

export interface ContainerSnapshot {
  name?: string;
  image?: string;
  running?: boolean;
}

export interface HostSnapshot {
  host?: string;
  listeners: ListenerSnapshot[];
  processes?: ProcessSnapshot[];
  containers?: ContainerSnapshot[];
}

export interface HostFinding {
  verdict: HostVerdict;
  address?: string;
  port?: number;
  pid?: number;
  owner?: string;
  markers: string[];
  reasons: string[];
  /** Set for ARTEX_LIKELY: one strong marker flags, two or more is high. */
  strength?: 'flag' | 'high';
}

export interface HostCheckResult {
  verdict: HostVerdict;
  findings: HostFinding[];
  note: string;
}

/** Candidate console/proxy ports that are inspected, never trusted by number. */
export const CANDIDATE_PORTS: ReadonlySet<number> = new Set([8787, 8788, 8790]);

export const ARTEX_FAVICON_SHA256 = '8b567c0244f2dbee787165aea9c4ddabaaafb0fdb3b29899ac898c60a589856b';

const ARTEX_TITLES = [
  'artex — autonomous penetration testing console',
  'artex: autonomous penetration testing console',
];

/** Image identities, reusing the identity-only approach of scanner-guard.ts. */
const KANBAN_DIR = 'local-proto/services/harness-kanban';
const KANBAN_NAME = 'harness-kanban';

/** Last path segment of an image reference, without tag or digest, lowercased. */
function imageName(image: string): string {
  const noDigest = image.toLowerCase().split('@')[0];
  const last = noDigest.split('/').pop() ?? '';
  return last.split(':')[0];
}

function hasArtexName(...values: Array<string | undefined>): boolean {
  return values.some((v) => typeof v === 'string' && /artex/i.test(v));
}

function jsonField(resp: HttpSnapshot | undefined, field: string): unknown {
  if (!resp || resp.json === undefined || resp.json === null || typeof resp.json !== 'object') return undefined;
  return (resp.json as Record<string, unknown>)[field];
}

function isKanbanHealth(resp: HttpSnapshot | undefined): boolean {
  return Boolean(resp && resp.status === 200 && jsonField(resp, 'service') === 'harness-kanban' && jsonField(resp, 'status') === 'ok');
}

function isKanbanOwner(l: ListenerSnapshot): boolean {
  // Exact match only (spec: container name or image harness-kanban). A name
  // that merely contains harness-kanban, such as a proxy or fork, is not it.
  const container = l.containerName?.toLowerCase().replace(/^\//, '');
  if (container === KANBAN_NAME) return true;
  if (l.image && imageName(l.image) === KANBAN_NAME) return true;
  const cmd = l.commandLine ?? '';
  if (cmd.includes('uvicorn app.main:app')) {
    const places = [l.cwd ?? '', ...(l.mounts ?? [])];
    if (places.some((p) => p.replace(/\\/g, '/').includes(KANBAN_DIR))) return true;
  }
  return false;
}

function ownerKnown(l: ListenerSnapshot): boolean {
  return Boolean(l.processName || l.containerName || l.image || l.commandLine);
}

function ownerLabel(l: ListenerSnapshot): string | undefined {
  return l.containerName ?? l.processName ?? l.image;
}

interface Markers {
  strong: string[];
  ambiguous: string[];
}

function artexMarkers(l: ListenerSnapshot): Markers {
  const strong: string[] = [];
  const ambiguous: string[] = [];
  const r = l.responses ?? {};

  if (jsonField(r.apiHealth, 'service') === 'artex') strong.push('/api/health service=artex');
  const title = r.root?.title?.trim().toLowerCase();
  if (title && ARTEX_TITLES.includes(title)) strong.push('ARTEX page title');
  if (r.favicon?.sha256 && r.favicon.sha256.toLowerCase() === ARTEX_FAVICON_SHA256) strong.push('ARTEX favicon sha256');
  if (hasArtexName(l.processName, l.containerName, l.image, l.commandLine)) strong.push('artex process/container/image name');

  // BaaRai returns only {"ok": true} to unauthenticated callers, so this is not absence.
  if (r.apiHealth && r.apiHealth.status === 200 && jsonField(r.apiHealth, 'ok') === true && jsonField(r.apiHealth, 'service') === undefined) {
    ambiguous.push('/api/health returned only ok (service hidden or absent)');
  }
  if (l.port === 8788 && r.apiHealth?.status === 407) ambiguous.push('407 proxy response on recording-proxy port');
  if (l.port === 8788 && r.health?.status === 407) ambiguous.push('407 proxy response on recording-proxy port');
  if (l.port === 8788 && r.root?.status === 407) ambiguous.push('407 proxy response on recording-proxy port');
  for (const [name, resp] of Object.entries(r)) {
    if (resp?.error) ambiguous.push(name + ' ' + resp.error);
  }
  return { strong, ambiguous };
}

function classifyListener(l: ListenerSnapshot): HostFinding {
  const base = { address: l.address, port: l.port, pid: l.pid, owner: ownerLabel(l) };
  const m = artexMarkers(l);
  const kanbanHealth = isKanbanHealth(l.responses?.health);
  const kanbanOwner = isKanbanOwner(l);

  if (m.strong.length > 0) {
    const reasons = ['strong ARTEX marker present'];
    if (kanbanHealth || kanbanOwner) reasons.push('Harness Kanban indicators contradict ARTEX markers');
    return { ...base, verdict: 'ARTEX_LIKELY', markers: m.strong, reasons, strength: m.strong.length >= 2 ? 'high' : 'flag' };
  }

  if (kanbanHealth && kanbanOwner && m.ambiguous.length === 0) {
    return { ...base, verdict: 'KNOWN_SERVICE', markers: ['/health service=harness-kanban', 'harness-kanban owner'], reasons: ['Harness Kanban exclusion fingerprint matched (health, owner, no ARTEX markers)'] };
  }

  const reasons: string[] = [];
  if (kanbanHealth && !kanbanOwner) reasons.push(ownerKnown(l) ? '/health matches harness-kanban but owner is not Harness Kanban' : '/health matches harness-kanban but owner is unreadable');
  if (kanbanOwner && !kanbanHealth) reasons.push('owner is Harness Kanban but /health does not match');
  if (kanbanHealth && kanbanOwner && m.ambiguous.length > 0) reasons.push('Harness Kanban fingerprint with ambiguous responses');
  reasons.push(...m.ambiguous);
  if (reasons.length === 0) reasons.push('listener on a candidate port or artex-named item without a decisive fingerprint');
  return { ...base, verdict: 'REVIEW', markers: [], reasons };
}

/**
 * Fill a listener's owner fields from the process table, joined by pid.
 * Collectors often record the listener table and the process table
 * separately (spec 6.1), so the artex name may only be in processes[].
 * Names already on the listener are kept; the table's name and command line
 * are added to the command line so the artex-name check sees both.
 */
function joinProcess(l: ListenerSnapshot, byPid: Map<number, ProcessSnapshot>): ListenerSnapshot {
  const p = l.pid !== undefined ? byPid.get(l.pid) : undefined;
  if (!p) return l;
  const extra = [p.name, p.commandLine].filter((v): v is string => typeof v === 'string' && v.length > 0 && v !== l.processName && v !== l.commandLine);
  return {
    ...l,
    processName: l.processName ?? p.name,
    commandLine: [l.commandLine, ...extra].filter(Boolean).join(' ') || undefined,
  };
}

/** A recorded ARTEX response marker (health, title or favicon), whatever the port. */
function hasRecordedArtexMarker(l: ListenerSnapshot): boolean {
  const r = l.responses ?? {};
  const title = r.root?.title?.trim().toLowerCase();
  return (
    jsonField(r.apiHealth, 'service') === 'artex' ||
    Boolean(title && ARTEX_TITLES.includes(title)) ||
    r.favicon?.sha256?.toLowerCase() === ARTEX_FAVICON_SHA256
  );
}

function relevant(l: ListenerSnapshot): boolean {
  return CANDIDATE_PORTS.has(l.port) || hasArtexName(l.processName, l.containerName, l.image, l.commandLine) || hasRecordedArtexMarker(l);
}

export function classifyHostSnapshot(snapshot: HostSnapshot): HostCheckResult {
  const findings: HostFinding[] = [];
  const byPid = new Map<number, ProcessSnapshot>();
  for (const p of snapshot.processes ?? []) if (p.pid !== undefined) byPid.set(p.pid, p);
  // Pids whose listener was classified; any other artex-named process is reported below.
  const classifiedPids = new Set<number>();
  for (const raw of snapshot.listeners ?? []) {
    const l = joinProcess(raw, byPid);
    if (!relevant(l)) continue;
    findings.push(classifyListener(l));
    if (l.pid !== undefined) classifiedPids.add(l.pid);
  }

  // artex-named processes or containers that are not tied to a classified listener.
  for (const p of snapshot.processes ?? []) {
    if (hasArtexName(p.name, p.commandLine) && !(p.pid !== undefined && classifiedPids.has(p.pid))) {
      findings.push({ verdict: 'REVIEW', pid: p.pid, owner: p.name, markers: ['artex process name'], reasons: ['artex-named process without a resolved listener'] });
    }
  }
  const listenerOwners = new Set((snapshot.listeners ?? []).flatMap((l) => [l.containerName, l.image]).filter(Boolean));
  for (const c of snapshot.containers ?? []) {
    if (!hasArtexName(c.name, c.image)) continue;
    if (c.running && (listenerOwners.has(c.name) || listenerOwners.has(c.image))) continue;
    if (c.running) {
      findings.push({ verdict: 'ARTEX_LIKELY', owner: c.name ?? c.image, markers: ['artex container/image name'], reasons: ['running artex-named container'], strength: 'flag' });
    } else {
      findings.push({ verdict: 'REVIEW', owner: c.name ?? c.image, markers: ['artex container/image name'], reasons: ['artex image or container present but not listening'] });
    }
  }

  let verdict: HostVerdict = 'NO_LISTENER';
  if (findings.some((f) => f.verdict === 'ARTEX_LIKELY')) verdict = 'ARTEX_LIKELY';
  else if (findings.some((f) => f.verdict === 'REVIEW')) verdict = 'REVIEW';
  else if (findings.some((f) => f.verdict === 'KNOWN_SERVICE')) verdict = 'KNOWN_SERVICE';

  const note =
    verdict === 'NO_LISTENER'
      ? 'no local listener found (not proof of absence: a console bound elsewhere or renamed is still possible)'
      : verdict === 'KNOWN_SERVICE'
        ? 'known-service: harness-kanban'
        : verdict;
  return { verdict, findings, note };
}
