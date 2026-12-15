/**
 * T3MP3ST BLU3H4T — ARTEX-like autonomous agent signals
 *
 * Behavioral checks for the ARTEX detector profile (Threat Watch spec,
 * Dec 14, 2026). Implemented from published defensive reporting; no ARTEX
 * code, rule text or prompts are used.
 *
 * Every check here uses event timestamps, so replays of historical logs do
 * not depend on wall-clock time.
 *
 * Signals and independence groups:
 *  - S1 bursts with think-time pauses  -> bimodal_timing          (timing)
 *  - S2 block then re-encoded retry    -> block_retry_reencoded   (evasion)
 *  - S3 LLM-style shell commands       -> llm_shell_style         (host-artifact)
 *  - S4 one-second sign-in cadence     -> signin_cadence_1s       (cadence)
 *  - S5 blocked source replaced        -> blocked_source_replaced (infrastructure)
 *  - U1-U3 ARTEX-associated UAs        -> supporting_user_agent   (supporting, never counts)
 */

import type { AIDetectionSignal, AISignalType, NormalizedEvent } from './types.js';

// =============================================================================
// INDEPENDENCE GROUPS AND WEIGHTS
// =============================================================================

export type IndependenceGroup =
  | 'timing'
  | 'evasion'
  | 'host-artifact'
  | 'cadence'
  | 'infrastructure'
  | 'attack-stage'
  | 'supporting'
  | 'none';

export const SIGNAL_INDEPENDENCE_GROUP: Record<AISignalType, IndependenceGroup> = {
  bimodal_timing: 'timing',
  rate_anomaly: 'timing',
  kill_chain_sequence: 'attack-stage',
  sequential_enumeration: 'attack-stage',
  block_retry_reencoded: 'evasion',
  llm_shell_style: 'host-artifact',
  signin_cadence_1s: 'cadence',
  blocked_source_replaced: 'infrastructure',
  supporting_user_agent: 'supporting',
  framework_signature: 'none',
  user_agent_match: 'none',
};

/** Signal types added by the ARTEX profile that must stay out of the generic gate. */
export const ARTEX_SIGNAL_TYPES: ReadonlySet<AISignalType> = new Set<AISignalType>([
  'block_retry_reencoded',
  'llm_shell_style',
  'signin_cadence_1s',
  'blocked_source_replaced',
  'supporting_user_agent',
]);

/** ARTEX-specific behavioral signals (S2-S5). At least one is required for an ARTEX alert. */
export const ARTEX_SPECIFIC_SIGNALS: ReadonlySet<AISignalType> = new Set<AISignalType>([
  'block_retry_reencoded',
  'llm_shell_style',
  'signin_cadence_1s',
  'blocked_source_replaced',
]);

export const ARTEX_WEIGHTS = {
  block_retry_reencoded: 0.7,
  llm_shell_style: 0.65,
  signin_cadence_1s: 0.7,
  blocked_source_replaced: 0.6,
  burst_pauses: 0.7,
} as const;

export const ARTEX_WINDOWS = {
  corroborationMs: 120_000,
  blockRetryMs: 10_000,
  replacementMs: 10 * 60_000,
  historyMs: 10 * 60_000,
} as const;

// =============================================================================
// SUPPORTING USER AGENTS (U1-U3)
// =============================================================================

export const ARTEX_SUPPORTING_USER_AGENTS: ReadonlyArray<{ needle: string; confidence: number }> = [
  { needle: 'artex-enrich/', confidence: 0.2 },
  { needle: 'norma/', confidence: 0.1 },
  { needle: 'mozilla/5.0 (artex)', confidence: 0.2 },
  { needle: 'artexverify/1.0', confidence: 0.2 },
  { needle: 'mozilla/5.0 (compatible; artex/1.0)', confidence: 0.2 },
  { needle: 'scopeweaver', confidence: 0.2 },
  { needle: 'spa-api-recon', confidence: 0.2 },
];

export function matchSupportingUserAgent(userAgent: string | undefined): { needle: string; confidence: number } | null {
  if (!userAgent) return null;
  const ua = userAgent.toLowerCase();
  let best: { needle: string; confidence: number } | null = null;
  for (const entry of ARTEX_SUPPORTING_USER_AGENTS) {
    if (ua.includes(entry.needle) && (!best || entry.confidence > best.confidence)) best = entry;
  }
  return best;
}

// =============================================================================
// EVENT FIELD HELPERS
// =============================================================================

function str(v: unknown): string | undefined {
  return typeof v === 'string' && v.length > 0 ? v : undefined;
}

/** Target key for cross-source correlation: explicit host, else target IP. */
export function targetKey(event: NormalizedEvent): string | undefined {
  const d = event.data ?? {};
  return (
    str(d['targetHost']) ??
    str(d['host']) ??
    str(event.headers?.['host']) ??
    str(event.headers?.['Host']) ??
    str(event.targetIP)
  );
}

/** Raw request target (path plus query) as logged. */
export function requestTarget(event: NormalizedEvent): string {
  const d = event.data ?? {};
  const query = str(d['query']) ?? str(d['queryString']);
  let target = event.path ?? '';
  if (!target) {
    const m = /^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(\S+)\s+HTTP\//im.exec(event.raw ?? '');
    if (m) target = m[1];
  }
  if (query && !target.includes('?')) target = target + '?' + query.replace(/^\?/, '');
  if (target && !target.includes('?') && event.raw) {
    // ELK keeps url.query as a separate field inside the raw record.
    const q = /"query"\s*:\s*"([^"]*)"/.exec(event.raw);
    if (q && q[1]) target = target + '?' + q[1];
  }
  if (target && !target.includes('?')) {
    // ELK maps url.path without the query; recover it from the raw record when present.
    const esc = target.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const m = new RegExp(esc + '\\?[^\\s"\']*').exec(event.raw ?? '');
    if (m) target = m[0];
  }
  return target;
}

function safeDecode(s: string): string {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}

/** Canonical form: repeated percent-decoding (bounded), '+' as space, lowercase. */
export function canonicalTarget(target: string): string {
  let cur = target.replace(/\+/g, ' ');
  for (let i = 0; i < 3; i++) {
    const next = safeDecode(cur).replace(/\+/g, ' ');
    if (next === cur) break;
    cur = next;
  }
  return cur.toLowerCase();
}

const HARMLESS_PARAMS = new Set(['_', 'cb', 'cache', 'cachebust', 'nocache', 't', 'ts', 'rand', 'rnd', 'utm_source', 'utm_medium', 'utm_campaign']);

function splitTarget(canonical: string): { path: string; params: string[] } {
  const q = canonical.indexOf('?');
  if (q < 0) return { path: canonical, params: [] };
  const params = canonical
    .slice(q + 1)
    .split('&')
    .filter((p) => p.length > 0)
    .filter((p) => !HARMLESS_PARAMS.has(p.split('=')[0]));
  params.sort();
  return { path: canonical.slice(0, q), params };
}

/** Same decoded resource; harmless cache-buster/tracking params are ignored. */
export function sameDecodedResource(a: string, b: string): boolean {
  const ca = splitTarget(canonicalTarget(a));
  const cb = splitTarget(canonicalTarget(b));
  return ca.path === cb.path && ca.params.join('&') === cb.params.join('&');
}

function headerRoute(event: NormalizedEvent): string {
  const h = event.headers ?? {};
  const keys = ['x-original-url', 'x-rewrite-url', 'x-http-method-override', 'x-method-override'];
  return keys
    .map((k) => {
      const found = Object.keys(h).find((name) => name.toLowerCase() === k);
      return found ? k + '=' + h[found] : '';
    })
    .filter(Boolean)
    .join(';');
}

export function isBlockResponse(event: NormalizedEvent): boolean {
  const s = event.statusCode;
  if (s === 403 || s === 406 || s === 429) return true;
  const action = str(event.data?.['action'])?.toLowerCase();
  if (action && /block|deny|denied|challenge|captcha/.test(action)) return true;
  if (event.data?.['blocked'] === true) return true;
  return false;
}

/** Explicit firewall/WAF block record (not merely a 4xx from the app). */
export function isExplicitBlock(event: NormalizedEvent): boolean {
  if (event.sourceType === 'firewall') return true;
  const action = str(event.data?.['action'])?.toLowerCase();
  if (action && /block|deny|denied|drop/.test(action)) return true;
  return event.data?.['blocked'] === true;
}

const SIGNIN_PATH = /(wp-login\.php|xmlrpc\.php|\/log-?in\b|\/sign-?in\b|\/auth\b|\/sso\b|\/oauth|\/token\b|\/sessions?\b)/i;

export function isSigninRequest(event: NormalizedEvent): boolean {
  return SIGNIN_PATH.test(requestTarget(event));
}

export function endpointFamily(event: NormalizedEvent): string {
  const t = canonicalTarget(requestTarget(event)).split('?')[0];
  if (SIGNIN_PATH.test(t)) return 'signin:' + t;
  return t;
}

export function accountOf(event: NormalizedEvent): string | undefined {
  const d = event.data ?? {};
  const direct = str(d['username']) ?? str(d['user']) ?? str(d['account']);
  if (direct) return direct.toLowerCase();
  const body = event.body ?? '';
  const m = /(?:^|[&\s"])(?:log|username|user|email)=([^&\s"]+)/i.exec(body);
  return m ? safeDecode(m[1]).toLowerCase() : undefined;
}

/** Command or script text, only when the event carries host/command telemetry. */
export function commandText(event: NormalizedEvent): string | undefined {
  const d = event.data ?? {};
  const parts = [d['command'], d['commandLine'], d['cmdline'], d['script'], d['scriptContent'], d['fileContent']]
    .filter((v): v is string => typeof v === 'string' && v.length > 0);
  if (parts.length === 0) return undefined;
  return parts.join('\n');
}

// =============================================================================
// ARTEX SIGNAL ENGINE
// =============================================================================

export interface ArtexEvaluation {
  /** Signals newly produced by this event (behavioral and supporting). */
  signals: AIDetectionSignal[];
  /** ARTEX-profile alert decision for this event, if the rule is met. */
  alert: ArtexAlertDecision | null;
}

export interface ArtexAlertDecision {
  confidence: number;
  groups: IndependenceGroup[];
  types: AISignalType[];
  supporting: string[];
  description: string;
}

interface Seen {
  event: NormalizedEvent;
  ts: number;
}

interface Recorded {
  signal: AIDetectionSignal;
  group: IndependenceGroup;
}

type ReplacedSignal = AIDetectionSignal & { blockedSource?: string };

function push<T>(map: Map<string, T[]>, key: string, value: T): T[] {
  let arr = map.get(key);
  if (!arr) {
    arr = [];
    map.set(key, arr);
  }
  arr.push(value);
  return arr;
}

function signal(type: AISignalType, confidence: number, source: string, detail: string, ts: number): AIDetectionSignal {
  return { type, confidence, sourceIP: source, detail, timestamp: ts };
}

export class ArtexSignalEngine {
  private bySource: Map<string, Seen[]> = new Map();
  private byTarget: Map<string, Seen[]> = new Map();
  private recorded: Map<string, Recorded[]> = new Map();
  private supportingUA: Map<string, Set<string>> = new Map();
  private lastAlertAt: Map<string, number> = new Map();

  /** Record an existing generic signal (bimodal_timing, rate_anomaly, kill_chain_sequence) with the event time. */
  noteGenericSignal(source: string, s: AIDetectionSignal, eventTs: number): void {
    const group = SIGNAL_INDEPENDENCE_GROUP[s.type];
    if (group === 'timing' || group === 'attack-stage') {
      push(this.recorded, source, { signal: { ...s, timestamp: eventTs }, group });
    }
  }

  observe(source: string, event: NormalizedEvent): ArtexEvaluation {
    const ts = event.timestamp;
    const out: AIDetectionSignal[] = [];

    const hist = push(this.bySource, source, { event, ts });
    this.trimSeen(hist, ts);
    const target = targetKey(event);
    if (target) this.trimSeen(push(this.byTarget, target, { event, ts }), ts);

    const ua = matchSupportingUserAgent(event.userAgent);
    if (ua) {
      const set = this.supportingUA.get(source) ?? new Set<string>();
      const fresh = !set.has(ua.needle);
      set.add(ua.needle);
      this.supportingUA.set(source, set);
      if (fresh) {
        out.push(signal('supporting_user_agent', ua.confidence, source, 'Supporting only: user agent contains ' + ua.needle + ' (not corroborating)', ts));
      }
    }

    const burst = this.checkBurstPauses(source, ts);
    const retry = this.checkBlockRetry(source, ts);
    const shell = this.checkShellStyle(source, event, ts);
    const cadence = this.checkSigninCadence(source, ts);
    const replaced: ReplacedSignal | null = target ? this.checkSourceReplaced(source, target, ts) : null;

    for (const c of [burst, retry, shell, cadence, replaced]) {
      if (!c) continue;
      out.push(c);
      push(this.recorded, source, { signal: c, group: SIGNAL_INDEPENDENCE_GROUP[c.type] });
    }

    // S5 is a target-level campaign signal: the blocked source carries it too.
    if (replaced?.blockedSource && replaced.blockedSource !== source) {
      push(this.recorded, replaced.blockedSource, { signal: replaced, group: 'infrastructure' });
    }

    this.trimRecorded(source, ts);
    return { signals: out, alert: this.evaluate(source, ts) };
  }

  getSupportingUserAgents(source: string): string[] {
    return Array.from(this.supportingUA.get(source) ?? []);
  }

  getRecordedSignals(source: string): AIDetectionSignal[] {
    return (this.recorded.get(source) ?? []).map((r) => r.signal);
  }

  // ---------------------------------------------------------------------------
  // S1: bursts with think-time pauses (ARTEX variant)
  // ---------------------------------------------------------------------------

  private checkBurstPauses(source: string, now: number): AIDetectionSignal | null {
    const times = (this.bySource.get(source) ?? [])
      .map((s) => s.ts)
      .filter((t) => t >= now - ARTEX_WINDOWS.corroborationMs && t <= now)
      .sort((a, b) => a - b);
    if (times.length < 9) return null;

    const bursts: Array<{ count: number }> = [];
    let count = 1;
    const gaps: number[] = [];
    for (let i = 1; i < times.length; i++) {
      const gap = times[i] - times[i - 1];
      if (gap < 1000) {
        count++;
      } else {
        bursts.push({ count });
        gaps.push(gap);
        count = 1;
      }
    }
    bursts.push({ count });

    // Longest run of qualifying bursts (>= 3 requests) joined by pauses of 2-15 s.
    let best = 0;
    let run = 0;
    for (let i = 0; i < bursts.length; i++) {
      if (bursts[i].count < 3) {
        run = 0;
        continue;
      }
      if (run === 0) {
        run = 1;
      } else {
        const pause = gaps[i - 1];
        run = pause >= 2000 && pause <= 15000 ? run + 1 : 1;
      }
      best = Math.max(best, run);
    }
    if (best < 3) return null;

    const intervals: number[] = [];
    for (let i = 1; i < times.length; i++) intervals.push(times[i] - times[i - 1]);
    const shortRatio = intervals.filter((d) => d < 1000).length / intervals.length;
    const pauseRatio = intervals.filter((d) => d >= 2000 && d <= 15000).length / intervals.length;
    const confidence = Math.max(ARTEX_WEIGHTS.burst_pauses, Math.min(shortRatio + pauseRatio, 1));
    return signal('bimodal_timing', Math.min(confidence, 1), source, 'ARTEX timing variant: ' + best + ' request bursts separated by think-time pauses (2-15 s)', now);
  }

  // ---------------------------------------------------------------------------
  // S2: block followed by the same request re-encoded or re-sent another way
  // ---------------------------------------------------------------------------

  private checkBlockRetry(source: string, now: number): AIDetectionSignal | null {
    const hist = (this.bySource.get(source) ?? []).filter((s) => s.ts >= now - ARTEX_WINDOWS.corroborationMs && s.ts <= now);
    let pairs = 0;
    for (let i = 0; i < hist.length; i++) {
      const blocked = hist[i];
      if (!isBlockResponse(blocked.event)) continue;
      const a = requestTarget(blocked.event);
      if (!a) continue;
      for (let j = i + 1; j < hist.length; j++) {
        const retry = hist[j];
        if (retry.ts - blocked.ts > ARTEX_WINDOWS.blockRetryMs) break;
        const b = requestTarget(retry.event);
        if (!b) continue;
        if (!sameDecodedResource(a, b)) continue;
        const rawDiffers = a !== b;
        const methodDiffers = (blocked.event.method ?? 'GET').toUpperCase() !== (retry.event.method ?? 'GET').toUpperCase();
        const routeDiffers = headerRoute(blocked.event) !== headerRoute(retry.event);
        if (rawDiffers || methodDiffers || routeDiffers) {
          pairs++;
          break;
        }
      }
    }
    if (pairs < 2) return null;
    return signal('block_retry_reencoded', ARTEX_WEIGHTS.block_retry_reencoded, source, 'Blocked request retried re-encoded or by another route: ' + pairs + ' pairs in 120 s', now);
  }

  // ---------------------------------------------------------------------------
  // S3: LLM-style shell commands (host/command telemetry only)
  // ---------------------------------------------------------------------------

  private checkShellStyle(source: string, event: NormalizedEvent, now: number): AIDetectionSignal | null {
    const text = commandText(event);
    if (!text) return null;
    const lines = text.split(/\r?\n/).map((l) => l.trim()).filter((l) => l.length > 0);
    if (lines.length === 0) return null;

    const stepBanners = lines.filter((l) => /\bstep\s*\d+\b/i.test(l) && (/^\s*(?:echo\s+)?["']?\s*(?:#+|\[|==+|--)/i.test(l) || /\bstep\s*\d+\s*[:.-]/i.test(l))).length;
    const hasSteps = stepBanners >= 2;

    const commentLines = lines.filter((l) => /(^|\s)#(?!!)/.test(l)).length;
    const mostlyCommented = lines.length >= 3 && commentLines / lines.length > 0.5;

    const swallows = lines.some((l) => /2>\s*\/dev\/null/.test(l) || /\|\|\s*(?:true|:)\s*(?:;|$)/.test(l));

    const features = [hasSteps, mostlyCommented, swallows].filter(Boolean).length;
    if (features < 2) return null;
    const names = [hasSteps ? 'step banners' : '', mostlyCommented ? 'comments on most lines' : '', swallows ? 'error-swallowing tails' : ''].filter(Boolean);
    return signal('llm_shell_style', ARTEX_WEIGHTS.llm_shell_style, source, 'LLM-style shell command/script: ' + names.join(', '), now);
  }

  // ---------------------------------------------------------------------------
  // S4: sign-ins at exact one-second intervals
  // ---------------------------------------------------------------------------

  private checkSigninCadence(source: string, now: number): AIDetectionSignal | null {
    const signins = (this.bySource.get(source) ?? [])
      .filter((s) => s.ts <= now && isSigninRequest(s.event))
      .slice(-60);
    if (signins.length < 10) return null;

    for (let start = 0; start + 10 <= signins.length; start++) {
      const times = signins.slice(start).map((s) => s.ts);
      // Whole-second log resolution cannot show exact 1 s spacing (spec 8).
      if (times.every((t) => t % 1000 === 0)) continue;
      const gaps: number[] = [];
      for (let i = 1; i < times.length; i++) gaps.push(times[i] - times[i - 1]);
      const near = gaps.filter((g) => Math.abs(g - 1000) <= 100).length / gaps.length;
      if (near < 0.8) continue;
      const mean = gaps.reduce((a, b) => a + b, 0) / gaps.length;
      const sd = Math.sqrt(gaps.reduce((a, b) => a + (b - mean) ** 2, 0) / gaps.length);
      if (sd > 150) continue;
      return signal('signin_cadence_1s', ARTEX_WEIGHTS.signin_cadence_1s, source, 'Sign-in attempts at exact 1 s intervals: ' + times.length + ' requests, ' + Math.round(near * 100) + '% of gaps within 1000±100 ms', now);
    }
    return null;
  }

  // ---------------------------------------------------------------------------
  // S5: blocked source replaced within minutes (keyed by target)
  // ---------------------------------------------------------------------------

  private checkSourceReplaced(source: string, target: string, now: number): ReplacedSignal | null {
    const all = (this.byTarget.get(target) ?? []).filter((s) => s.ts <= now && s.ts >= now - ARTEX_WINDOWS.historyMs);
    const srcOf = (s: Seen): string => s.event.sourceIP ?? s.event.source;

    const blockedAt = new Map<string, number>();
    const blockCounts = new Map<string, number>();
    for (const s of all) {
      const src = srcOf(s);
      if (isExplicitBlock(s.event)) {
        blockedAt.set(src, Math.max(blockedAt.get(src) ?? 0, s.ts));
      } else if (isBlockResponse(s.event)) {
        const n = (blockCounts.get(src) ?? 0) + 1;
        blockCounts.set(src, n);
        if (n >= 2) blockedAt.set(src, Math.max(blockedAt.get(src) ?? 0, s.ts));
      }
    }

    for (const [blocked, tBlock] of blockedAt) {
      if (blocked === source) continue;
      if (now - tBlock > ARTEX_WINDOWS.replacementMs || now < tBlock) continue;
      const before = all.filter((s) => srcOf(s) === blocked && s.ts <= tBlock);
      const after = all.filter((s) => srcOf(s) === source && s.ts > tBlock);
      if (before.length === 0 || after.length < 3) continue;

      const famBefore = new Set(before.map((s) => endpointFamily(s.event)));
      const famAfter = after.map((s) => endpointFamily(s.event));
      const sharedFam = famAfter.filter((f) => famBefore.has(f)).length / famAfter.length;
      if (sharedFam < 0.6) continue;

      const acctBefore = new Set(before.map((s) => accountOf(s.event)).filter((a): a is string => Boolean(a)));
      const acctAfter = new Set(after.map((s) => accountOf(s.event)).filter((a): a is string => Boolean(a)));
      const uaBefore = new Set(before.map((s) => s.event.userAgent).filter((a): a is string => Boolean(a)));
      const uaAfter = new Set(after.map((s) => s.event.userAgent).filter((a): a is string => Boolean(a)));
      const acctOverlap = [...acctAfter].some((a) => acctBefore.has(a));
      const uaOverlap = [...uaAfter].some((u) => uaBefore.has(u));
      const payloadBefore = new Set(before.map((s) => canonicalTarget(requestTarget(s.event))));
      const payloadOverlap = after.some((s) => requestTarget(s.event).includes('?') && payloadBefore.has(canonicalTarget(requestTarget(s.event))));
      if (!acctOverlap && !uaOverlap && !payloadOverlap) continue;

      const sig = signal(
        'blocked_source_replaced',
        ARTEX_WEIGHTS.blocked_source_replaced,
        source,
        'Campaign on ' + target + ': blocked source ' + blocked + ' replaced by ' + source + ' within ' + Math.round((now - tBlock) / 1000) + ' s (same endpoint family' + (acctOverlap ? ' and account set' : '') + ')',
        now,
      ) as ReplacedSignal;
      sig.blockedSource = blocked;
      return sig;
    }
    return null;
  }

  // ---------------------------------------------------------------------------
  // ARTEX alert rule (spec 3.5)
  // ---------------------------------------------------------------------------

  private evaluate(source: string, now: number): ArtexAlertDecision | null {
    const rec = this.recorded.get(source) ?? [];
    const groups = new Map<IndependenceGroup, AISignalType>();
    let specific = false;
    const confidences: number[] = [];
    for (const r of rec) {
      const age = now - r.signal.timestamp;
      const window = r.signal.type === 'blocked_source_replaced' ? ARTEX_WINDOWS.replacementMs : ARTEX_WINDOWS.corroborationMs;
      if (age < 0 || age > window) continue;
      if (r.group === 'supporting' || r.group === 'none') continue;
      if (!groups.has(r.group)) {
        groups.set(r.group, r.signal.type);
        confidences.push(r.signal.confidence);
      }
      if (ARTEX_SPECIFIC_SIGNALS.has(r.signal.type)) specific = true;
    }
    if (groups.size < 2 || !specific) return null;

    const last = this.lastAlertAt.get(source);
    if (last !== undefined && now >= last && now - last <= ARTEX_WINDOWS.corroborationMs) return null;
    this.lastAlertAt.set(source, now);

    const avg = confidences.reduce((a, b) => a + b, 0) / confidences.length;
    const confidence = Math.min(avg * (1 + groups.size * 0.1), 1);
    const types = Array.from(groups.values());
    const supporting = this.getSupportingUserAgents(source);
    const description = [
      'ARTEX-like autonomous agent behavior from ' + source + ' (behavior match, not proof of ARTEX)',
      groups.size + ' independent signal groups: ' + Array.from(groups.keys()).join(', ') + ' (' + types.join(', ') + ')',
      supporting.length > 0 ? 'Supporting UA (not counted): ' + supporting.join(', ') : '',
    ].filter(Boolean).join('. ');
    return { confidence, groups: Array.from(groups.keys()), types, supporting, description };
  }

  private trimSeen(arr: Seen[], now: number): void {
    while (arr.length > 0 && arr[0].ts < now - ARTEX_WINDOWS.historyMs * 2) arr.shift();
    if (arr.length > 2000) arr.splice(0, arr.length - 1000);
  }

  private trimRecorded(source: string, now: number): void {
    const rec = this.recorded.get(source);
    if (!rec) return;
    const kept = rec.filter((r) => now - r.signal.timestamp <= ARTEX_WINDOWS.historyMs * 2);
    this.recorded.set(source, kept.length > 500 ? kept.slice(-250) : kept);
  }
}
