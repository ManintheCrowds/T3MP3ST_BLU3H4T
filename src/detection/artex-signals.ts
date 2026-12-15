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

/**
 * Bounds on per-event work and per-source state. Log volume is attacker
 * controlled, so every check scans a fixed-size slice of history and long
 * fields are capped before they are parsed.
 */
export const ARTEX_LIMITS = {
  /** Longest request target (path plus query) kept for comparison. */
  maxTargetChars: 4096,
  /** Longest prefix of a raw record scanned for a request line or query. */
  maxRawScanChars: 16_384,
  /** Longest body prefix scanned for an account name. */
  maxBodyScanChars: 16_384,
  /** Longest command/script text read for S3. */
  maxCommandChars: 65_536,
  /** Events kept per source. */
  maxSourceHistory: 500,
  /** Most recent per-source events a single check scans. */
  maxScan: 200,
  /** Sign-in timestamps kept per source for S4. */
  maxSignins: 60,
  /** Events kept per source per target for S5. */
  maxTargetSourceHistory: 100,
  /** Blocked sources tracked per target for S5. */
  maxBlockedPerTarget: 32,
  /** Block-response timestamps kept per blocked source for S5. */
  maxBlockResponses: 10,
  /** Recorded signals kept per source. */
  maxRecorded: 500,
  /** Sources with per-source state; the least recently seen is evicted first. */
  maxSources: 10_000,
  /** Targets with S5 state; the least recently seen is evicted first. */
  maxTargets: 2_000,
  /** Sources tracked per target for S5. */
  maxSourcesPerTarget: 256,
  /** Run the idle-key sweep once per this many observed events. */
  sweepEvery: 1024,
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

/** Raw request target (path plus query) as logged, capped at ARTEX_LIMITS.maxTargetChars. */
export function requestTarget(event: NormalizedEvent): string {
  const d = event.data ?? {};
  const query = str(d['query']) ?? str(d['queryString']);
  // Only a bounded prefix of the raw record is scanned, so a huge raw line
  // cannot make each event expensive.
  const raw = (event.raw ?? '').slice(0, ARTEX_LIMITS.maxRawScanChars);
  let target = (event.path ?? '').slice(0, ARTEX_LIMITS.maxTargetChars);
  if (!target) {
    const m = /^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(\S+)\s+HTTP\//im.exec(raw);
    if (m) target = m[1].slice(0, ARTEX_LIMITS.maxTargetChars);
  }
  if (query && !target.includes('?')) target = target + '?' + query.replace(/^\?/, '');
  if (target && !target.includes('?') && raw) {
    // ELK keeps url.query as a separate field inside the raw record.
    const q = /"query"\s*:\s*"([^"]*)"/.exec(raw);
    if (q && q[1]) target = target + '?' + q[1];
  }
  if (target && !target.includes('?') && raw) {
    // ELK maps url.path without the query; recover it from the raw record when present.
    const esc = target.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const m = new RegExp(esc + '\\?[^\\s"\']*').exec(raw);
    if (m) target = m[0];
  }
  return target.slice(0, ARTEX_LIMITS.maxTargetChars);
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

/**
 * Raw target with the values of harmless parameters blanked (keys, order and
 * encoding of everything else kept), plus each harmless parameter's raw and
 * decoded value. Used by S2 so a retry that changes only a cache-buster value
 * is not counted as a re-encoding.
 */
export function harmlessView(target: string): { core: string; harmless: Map<string, { raw: string; canon: string }> } {
  const q = target.indexOf('?');
  const harmless = new Map<string, { raw: string; canon: string }>();
  if (q < 0) return { core: target, harmless };
  const parts = target.slice(q + 1).split('&').map((part) => {
    const eq = part.indexOf('=');
    const rawKey = eq < 0 ? part : part.slice(0, eq);
    const key = canonicalTarget(rawKey);
    if (!HARMLESS_PARAMS.has(key)) return part;
    const raw = eq < 0 ? '' : part.slice(eq + 1);
    harmless.set(key, { raw, canon: canonicalTarget(raw) });
    return rawKey + '=';
  });
  return { core: target.slice(0, q + 1) + parts.join('&'), harmless };
}

/** True when the retry's raw form differs in more than a cache-buster value. */
export function rawFormDiffers(blocked: string, retry: string): boolean {
  if (blocked === retry) return false;
  const a = harmlessView(blocked);
  const b = harmlessView(retry);
  // Encoding, case or parameter changes outside harmless values, or harmless
  // parameters added, dropped or reordered.
  if (a.core !== b.core) return true;
  // A payload re-encoded inside a harmless-named parameter: same decoded value, different raw form.
  for (const [key, va] of a.harmless) {
    const vb = b.harmless.get(key);
    if (vb && va.canon === vb.canon && va.raw !== vb.raw) return true;
  }
  return false;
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

/** Static page assets a browser fetches with each page load. */
const STATIC_ASSET = /\.(?:css|js|mjs|map|png|jpe?g|gif|svg|webp|avif|ico|bmp|woff2?|ttf|otf|eot)$/;

export function isStaticAsset(canonicalPath: string): boolean {
  return STATIC_ASSET.test(canonicalPath.split('?')[0]);
}

function familyOf(canonical: string): string {
  const t = canonical.split('?')[0];
  if (SIGNIN_PATH.test(t)) return 'signin:' + t;
  return t;
}

export function endpointFamily(event: NormalizedEvent): string {
  return familyOf(canonicalTarget(requestTarget(event)));
}

export function accountOf(event: NormalizedEvent): string | undefined {
  const d = event.data ?? {};
  const direct = str(d['username']) ?? str(d['user']) ?? str(d['account']);
  if (direct) return direct.toLowerCase();
  const body = (event.body ?? '').slice(0, ARTEX_LIMITS.maxBodyScanChars);
  const m = /(?:^|[&\s"])(?:log|username|user|email)=([^&\s"]+)/i.exec(body);
  return m ? safeDecode(m[1]).toLowerCase() : undefined;
}

/** Command or script text, only when the event carries host/command telemetry. */
export function commandText(event: NormalizedEvent): string | undefined {
  const d = event.data ?? {};
  const parts = [d['command'], d['commandLine'], d['cmdline'], d['script'], d['scriptContent'], d['fileContent']]
    .filter((v): v is string => typeof v === 'string' && v.length > 0);
  if (parts.length === 0) return undefined;
  return parts.join('\n').slice(0, ARTEX_LIMITS.maxCommandChars);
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
  /**
   * Whether the alert may set sticky confirmation. False when the only
   * ARTEX-specific evidence is S5 (blocked_source_replaced): that signal is
   * cross-source and can be triggered by a third party getting a source
   * blocked, so on its own it must never pin a source forever.
   */
  sticky: boolean;
}

/** One observed event plus the fields the checks need, derived once. */
interface Seen {
  event: NormalizedEvent;
  ts: number;
  src: string;
  /** Raw request target (capped). */
  target: string;
  /** Canonical (decoded, lowercased) request target. */
  canonical: string;
  /** Canonical resource key: path plus sorted non-harmless parameters. */
  resource: string;
  family: string;
  account?: string;
  method: string;
  route: string;
  block: boolean;
  explicitBlock: boolean;
  signin: boolean;
  /** Static page asset (stylesheet, script, image, font). */
  asset: boolean;
  /** S2: this blocked request already has a re-encoded retry. */
  paired: boolean;
}

interface Recorded {
  signal: AIDetectionSignal;
  group: IndependenceGroup;
}

interface BlockState {
  explicitAt?: number;
  responses: number[];
}

interface TargetState {
  lastTs: number;
  sources: Map<string, Seen[]>;
  blocks: Map<string, BlockState>;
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

/** Move key to the most-recently-used end of the map. */
function touch<K, V>(map: Map<K, V>, key: K, value: V): void {
  map.delete(key);
  map.set(key, value);
}

/** Evict least-recently-used keys past max; returns the evicted keys. */
function evictOver<K, V>(map: Map<K, V>, max: number): K[] {
  const out: K[] = [];
  while (map.size > max) {
    const oldest = map.keys().next().value as K;
    map.delete(oldest);
    out.push(oldest);
  }
  return out;
}

/** Keep at most max items; trims in chunks so the cost is amortized O(1). */
function capArray<T>(arr: T[], max: number): void {
  if (arr.length > max) arr.splice(0, arr.length - Math.floor(max / 2));
}

/** The last max items of arr (no copy of the whole array). */
function tail<T>(arr: T[], max: number): T[] {
  return arr.length > max ? arr.slice(arr.length - max) : arr;
}

function signal(type: AISignalType, confidence: number, source: string, detail: string, ts: number): AIDetectionSignal {
  return { type, confidence, sourceIP: source, detail, timestamp: ts };
}

function makeSeen(event: NormalizedEvent): Seen {
  const target = requestTarget(event);
  const canonical = canonicalTarget(target);
  const split = splitTarget(canonical);
  return {
    event,
    ts: event.timestamp,
    src: event.sourceIP ?? event.source,
    target,
    canonical,
    resource: split.path + '?' + split.params.join('&'),
    family: familyOf(canonical),
    account: accountOf(event),
    method: (event.method ?? 'GET').toUpperCase(),
    route: headerRoute(event),
    block: isBlockResponse(event),
    explicitBlock: isExplicitBlock(event),
    signin: SIGNIN_PATH.test(target),
    asset: isStaticAsset(canonical),
    paired: false,
  };
}

export class ArtexSignalEngine {
  private bySource: Map<string, Seen[]> = new Map();
  private byTarget: Map<string, TargetState> = new Map();
  /** S2: timestamps of blocked requests that got a re-encoded retry. */
  private retryPairs: Map<string, number[]> = new Map();
  /** S4: sign-in timestamps per source. */
  private signins: Map<string, number[]> = new Map();
  private recorded: Map<string, Recorded[]> = new Map();
  private supportingUA: Map<string, Set<string>> = new Map();
  private supportingSignals: Map<string, AIDetectionSignal[]> = new Map();
  private lastAlertAt: Map<string, number> = new Map();
  private observed = 0;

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

    const seen = makeSeen(event);
    // LRU order: the source moves to the most-recently-seen end.
    const hist = this.bySource.get(source) ?? [];
    hist.push(seen);
    touch(this.bySource, source, hist);
    for (const old of evictOver(this.bySource, ARTEX_LIMITS.maxSources)) this.forgetSource(old);
    if (++this.observed % ARTEX_LIMITS.sweepEvery === 0) this.sweep(ts);
    this.trimSeen(hist, ts, ARTEX_LIMITS.maxSourceHistory);
    if (seen.signin) capArray(push(this.signins, source, ts), ARTEX_LIMITS.maxSignins);
    const target = targetKey(event);
    if (target) this.noteTarget(target, source, seen);

    const ua = matchSupportingUserAgent(event.userAgent);
    if (ua) {
      const set = this.supportingUA.get(source) ?? new Set<string>();
      const fresh = !set.has(ua.needle);
      set.add(ua.needle);
      this.supportingUA.set(source, set);
      if (fresh) {
        const sup = signal('supporting_user_agent', ua.confidence, source, 'Supporting only: user agent contains ' + ua.needle + ' (not corroborating)', ts);
        out.push(sup);
        push(this.supportingSignals, source, sup);
      }
    }

    const burst = this.checkBurstPauses(source, ts);
    const retry = this.checkBlockRetry(source, seen);
    const shell = this.checkShellStyle(source, event, ts);
    const cadence = seen.signin ? this.checkSigninCadence(source, ts) : null;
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
    evictOver(this.recorded, ARTEX_LIMITS.maxSources);

    this.trimRecorded(source, ts);
    return { signals: out, alert: this.evaluate(source, ts) };
  }

  /** Supporting user-agent signals recorded for a source (never corroborating). */
  getSupportingSignals(source: string): AIDetectionSignal[] {
    return this.supportingSignals.get(source) ?? [];
  }

  /** Number of keys held in each per-source and per-target map. */
  stateSizes(): { sources: number; targets: number; recorded: number; supportingUA: number; lastAlertAt: number; retryPairs: number; signins: number } {
    return {
      sources: this.bySource.size,
      targets: this.byTarget.size,
      recorded: this.recorded.size,
      supportingUA: Math.max(this.supportingUA.size, this.supportingSignals.size),
      lastAlertAt: this.lastAlertAt.size,
      retryPairs: this.retryPairs.size,
      signins: this.signins.size,
    };
  }

  private forgetSource(source: string): void {
    this.bySource.delete(source);
    this.retryPairs.delete(source);
    this.signins.delete(source);
    this.recorded.delete(source);
    this.supportingUA.delete(source);
    this.supportingSignals.delete(source);
    this.lastAlertAt.delete(source);
  }

  /** Drop sources and targets idle for longer than twice the history window. */
  private sweep(now: number): void {
    const cutoff = now - ARTEX_WINDOWS.historyMs * 2;
    for (const [source, hist] of this.bySource) {
      const last = hist.length > 0 ? hist[hist.length - 1].ts : -Infinity;
      if (last >= cutoff) continue;
      this.forgetSource(source);
    }
    for (const [target, state] of this.byTarget) {
      if (state.lastTs < cutoff) this.byTarget.delete(target);
    }
    // Recorded signals can be keyed by a blocked source that was evicted.
    for (const [source, rec] of this.recorded) {
      if (!this.bySource.has(source) && rec.every((r) => r.signal.timestamp < cutoff)) this.recorded.delete(source);
    }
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
    // Static assets are left out: a browser loading a page fetches its CSS,
    // scripts and images in a sub-second burst, then the reader pauses, which
    // would otherwise look like agent bursts with think-time (Auditor L5).
    const times = tail(this.bySource.get(source) ?? [], ARTEX_LIMITS.maxScan)
      .filter((s) => !s.asset)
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

  private checkBlockRetry(source: string, cur: Seen): AIDetectionSignal | null {
    // Incremental: pair the new event with earlier blocked requests in the last
    // 10 s (bounded scan), then count paired blocks inside the 120 s window.
    // The signal is emitted only when this event forms a new pair.
    const hist = this.bySource.get(source) ?? [];
    const now = cur.ts;
    let newPair = false;
    if (cur.target) {
      const lowest = Math.max(0, hist.length - 1 - ARTEX_LIMITS.maxScan);
      for (let i = hist.length - 2; i >= lowest; i--) {
        const blocked = hist[i];
        if (blocked.ts < now - ARTEX_WINDOWS.blockRetryMs) break;
        if (blocked.paired || !blocked.block || !blocked.target || blocked.ts > now) continue;
        if (blocked.resource !== cur.resource) continue;
        const rawDiffers = rawFormDiffers(blocked.target, cur.target);
        const methodDiffers = blocked.method !== cur.method;
        const routeDiffers = blocked.route !== cur.route;
        if (rawDiffers || methodDiffers || routeDiffers) {
          blocked.paired = true;
          newPair = true;
          capArray(push(this.retryPairs, source, blocked.ts), ARTEX_LIMITS.maxScan);
        }
      }
    }
    if (!newPair) return null;
    const pairs = (this.retryPairs.get(source) ?? []).filter((t) => t >= now - ARTEX_WINDOWS.corroborationMs && t <= now).length;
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
    const signins = (this.signins.get(source) ?? []).filter((t) => t <= now).slice(-ARTEX_LIMITS.maxSignins);
    if (signins.length < 10) return null;

    for (let start = 0; start + 10 <= signins.length; start++) {
      const times = signins.slice(start);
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

  private noteTarget(target: string, source: string, seen: Seen): void {
    const state = this.byTarget.get(target) ?? { lastTs: seen.ts, sources: new Map<string, Seen[]>(), blocks: new Map<string, BlockState>() };
    state.lastTs = Math.max(state.lastTs, seen.ts);
    touch(this.byTarget, target, state);
    evictOver(this.byTarget, ARTEX_LIMITS.maxTargets);
    const list = state.sources.get(source) ?? [];
    list.push(seen);
    touch(state.sources, source, list);
    evictOver(state.sources, ARTEX_LIMITS.maxSourcesPerTarget);
    this.trimSeen(list, seen.ts, ARTEX_LIMITS.maxTargetSourceHistory);
    if (seen.explicitBlock || seen.block) {
      const b = state.blocks.get(source) ?? { responses: [] };
      if (seen.explicitBlock) b.explicitAt = Math.max(b.explicitAt ?? 0, seen.ts);
      else {
        b.responses.push(seen.ts);
        if (b.responses.length > ARTEX_LIMITS.maxBlockResponses) b.responses.splice(0, b.responses.length - ARTEX_LIMITS.maxBlockResponses);
      }
      // Most recently blocked sources last; drop the oldest past the cap.
      state.blocks.delete(source);
      state.blocks.set(source, b);
      if (state.blocks.size > ARTEX_LIMITS.maxBlockedPerTarget) {
        const oldest = state.blocks.keys().next().value;
        if (oldest !== undefined) state.blocks.delete(oldest);
      }
    }
  }

  /** When a source counts as blocked, as of now: an explicit block, or the latest of 2+ block responses. */
  private blockedAt(b: BlockState, now: number): number | undefined {
    const lo = now - ARTEX_WINDOWS.historyMs;
    let at: number | undefined;
    if (b.explicitAt !== undefined && b.explicitAt >= lo && b.explicitAt <= now) at = b.explicitAt;
    const resp = b.responses.filter((t) => t >= lo && t <= now);
    if (resp.length >= 2) {
      const latest = Math.max(...resp);
      at = at === undefined ? latest : Math.max(at, latest);
    }
    return at;
  }

  private checkSourceReplaced(source: string, target: string, now: number): ReplacedSignal | null {
    const state = this.byTarget.get(target);
    if (!state || state.blocks.size === 0) return null;
    const mine = (state.sources.get(source) ?? []).filter((s) => s.ts <= now && s.ts >= now - ARTEX_WINDOWS.historyMs);
    if (mine.length < 3) return null;

    for (const [blocked, b] of state.blocks) {
      if (blocked === source) continue;
      const tBlock = this.blockedAt(b, now);
      if (tBlock === undefined || now - tBlock > ARTEX_WINDOWS.replacementMs || now < tBlock) continue;
      const before = (state.sources.get(blocked) ?? []).filter((s) => s.ts <= tBlock && s.ts >= now - ARTEX_WINDOWS.historyMs);
      const after = mine.filter((s) => s.ts > tBlock);
      if (before.length === 0 || after.length < 3) continue;

      const famBefore = new Set(before.map((s) => s.family));
      const sharedFam = after.filter((s) => famBefore.has(s.family)).length / after.length;
      if (sharedFam < 0.6) continue;

      // Campaign fingerprint (spec 3.3 S5): the same account set or the same
      // payload. A shared user-agent string is never enough on its own: a
      // mainstream browser UA is shared by countless unrelated visitors, so
      // counting it would let anyone who gets a source blocked frame later
      // visitors (Auditor M2). A shared UA only adds to the detail text.
      const acctBefore = new Set(before.map((s) => s.account).filter((a): a is string => Boolean(a)));
      const acctOverlap = after.some((s) => s.account !== undefined && acctBefore.has(s.account));
      const payloadBefore = new Set(before.filter((s) => s.target.includes('?')).map((s) => s.canonical));
      const payloadOverlap = after.some((s) => s.target.includes('?') && payloadBefore.has(s.canonical));
      if (!acctOverlap && !payloadOverlap) continue;
      const uaBefore = new Set(before.map((s) => s.event.userAgent).filter((a): a is string => Boolean(a)));
      const uaOverlap = after.some((s) => s.event.userAgent !== undefined && uaBefore.has(s.event.userAgent));
      const shared = [acctOverlap ? 'account set' : '', payloadOverlap ? 'payload' : '', uaOverlap ? 'user agent' : ''].filter(Boolean);

      const sig = signal(
        'blocked_source_replaced',
        ARTEX_WEIGHTS.blocked_source_replaced,
        source,
        'Campaign on ' + target + ': blocked source ' + blocked + ' replaced by ' + source + ' within ' + Math.round((now - tBlock) / 1000) + ' s (same endpoint family, ' + shared.join(', ') + ')',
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
    const specificTypes = new Set<AISignalType>();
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
      if (ARTEX_SPECIFIC_SIGNALS.has(r.signal.type)) specificTypes.add(r.signal.type);
    }
    if (groups.size < 2 || specificTypes.size === 0) return null;
    const sticky = [...specificTypes].some((t) => t !== 'blocked_source_replaced');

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
    return { confidence, groups: Array.from(groups.keys()), types, supporting, description, sticky };
  }

  private trimSeen(arr: Seen[], now: number, max: number): void {
    let drop = 0;
    while (drop < arr.length && arr[drop].ts < now - ARTEX_WINDOWS.historyMs * 2) drop++;
    if (drop > 0) arr.splice(0, drop);
    capArray(arr, max);
  }

  private trimRecorded(source: string, now: number): void {
    const rec = this.recorded.get(source);
    if (!rec) return;
    const kept = rec.filter((r) => now - r.signal.timestamp <= ARTEX_WINDOWS.historyMs * 2);
    this.recorded.set(source, kept.length > ARTEX_LIMITS.maxRecorded ? kept.slice(-Math.floor(ARTEX_LIMITS.maxRecorded / 2)) : kept);
  }
}
