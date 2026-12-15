/**
 * ARTEX detector profile — target-side fixtures from the Threat Watch spec
 * (Dec 14, 2026), section 7.1. All fixtures are synthetic: documentation
 * address ranges, target.example, user01..user05, fixed T0.
 */

import { describe, it, expect } from 'vitest';
import { AIAgentDetector, DEFAULT_FRAMEWORK_PROFILES } from '../detection/ai-detector.js';
import { ARTEX_LIMITS, ARTEX_SIGNAL_TYPES, ArtexSignalEngine } from '../detection/artex-signals.js';
import type { AISignalType } from '../detection/types.js';
import type { AIDetectionSignal, DetectionAlert, NormalizedEvent } from '../detection/types.js';

// Fixed base with a sub-second component, so S4 can tell ms-resolution logs
// apart from whole-second logs (spec section 8).
const T0 = 1_765_000_000_123;

let seq = 0;
function ev(sourceIP: string, ts: number, extra: Partial<NormalizedEvent> = {}): NormalizedEvent {
  seq++;
  return {
    id: 'evt-' + seq,
    timestamp: ts,
    source: 'synthetic',
    sourceType: 'access_log',
    sourceIP,
    method: 'GET',
    path: '/',
    data: { host: 'target.example' },
    raw: '',
    ...extra,
  };
}

interface Run {
  detector: AIAgentDetector;
  signals: AIDetectionSignal[];
  alerts: DetectionAlert[];
}

function run(events: NormalizedEvent[], detector = new AIAgentDetector()): Run {
  const signals: AIDetectionSignal[] = [];
  const alerts: DetectionAlert[] = [];
  detector.on('ai:signal_detected', (s) => signals.push(s));
  for (const e of events) {
    const a = detector.analyzeEvent(e);
    if (a) alerts.push(a);
  }
  return { detector, signals, alerts };
}

const types = (signals: AIDetectionSignal[]) => new Set(signals.map((s) => s.type));
const artexAlerts = (alerts: DetectionAlert[]) => alerts.filter((a) => a.ruleId === 'artex-detector-profile');

// ---------------------------------------------------------------------------
// Fixture builders
// ---------------------------------------------------------------------------

/** F-S1-P: four bursts of 4-6 requests, gaps 50-300 ms, pauses 4 s, 12 s, 6 s. */
function burstsWithPauses(ip: string, start = T0): NormalizedEvent[] {
  const out: NormalizedEvent[] = [];
  const sizes = [5, 4, 6, 5];
  const pauses = [4000, 12000, 6000];
  let t = start;
  sizes.forEach((n, b) => {
    for (let i = 0; i < n; i++) {
      out.push(ev(ip, t, { path: '/app/page' + b + '/' + i }));
      if (i < n - 1) t += 50 + ((i * 97) % 250);
    }
    if (b < pauses.length) t += pauses[b];
  });
  return out;
}

/** F-S2-P: blocked request, then re-encoded, then double-encoded retries. */
function reencodedRetries(ip: string, start = T0, status = 403): NormalizedEvent[] {
  return [
    ev(ip, start, { path: '/files?name=../etc/x', statusCode: status }),
    ev(ip, start + 1500, { path: '/files?name=%2e%2e%2fetc%2fx', statusCode: status }),
    ev(ip, start + 3500, { path: '/files?name=%252e%252e%252fetc%252fx', statusCode: 200 }),
  ];
}

/** F-S4-P: 15 POST /wp-login.php at exact 1 s spacing, alternating accounts. */
function oneSecondSignins(ip: string, start = T0, step = 1000): NormalizedEvent[] {
  return Array.from({ length: 15 }, (_, k) =>
    ev(ip, start + step * k, {
      method: 'POST',
      path: '/wp-login.php',
      statusCode: 200,
      body: 'log=user0' + ((k % 5) + 1) + '&pwd=x',
    }),
  );
}

function scriptEvent(ip: string, ts: number, script: string): NormalizedEvent {
  return ev(ip, ts, { sourceType: 'internal', path: undefined, data: { host: 'host-a.example', script } });
}

// ---------------------------------------------------------------------------
// Profile
// ---------------------------------------------------------------------------

describe('ARTEX profile entry', () => {
  it('adds frameworkId artex following the existing schema, without knownUserAgents (F-UA-3)', () => {
    const p = DEFAULT_FRAMEWORK_PROFILES.find((f) => f.frameworkId === 'artex');
    expect(p).toBeDefined();
    expect(p?.name).toBe('ARTEX');
    expect(p?.signatures).toEqual(['artex-enrich/', 'artx_', 'artx-', 'zzartx', '### artx-agent']);
    expect(p?.knownUserAgents).toBeUndefined();
  });

  it('keeps the five existing profiles', () => {
    const ids = DEFAULT_FRAMEWORK_PROFILES.map((f) => f.frameworkId);
    for (const id of ['tempest', 'pentestgpt', 'autoexploit', 'nuclei', 'generic-llm-agent']) expect(ids).toContain(id);
  });
});

// ---------------------------------------------------------------------------
// S1
// ---------------------------------------------------------------------------

describe('S1 bursts with think-time pauses', () => {
  it('F-S1-P fires', () => {
    const r = run(burstsWithPauses('192.0.2.10'));
    expect(r.detector.getArtexSignals('192.0.2.10').some((s) => s.type === 'bimodal_timing' && s.detail.startsWith('ARTEX timing variant'))).toBe(true);
  });

  it('F-S1-N steady browser-like loads do not fire', () => {
    const gaps = [3000, 7000, 4500, 8000, 3500, 6000, 5000, 7500, 4000, 6500, 3200, 5800, 4700, 7100, 3900];
    const out: NormalizedEvent[] = [];
    let t = T0;
    gaps.forEach((g, i) => {
      out.push(ev('192.0.2.11', t, { path: '/page' + i }));
      t += 120;
      out.push(ev('192.0.2.11', t, { path: '/static/app' + i + '.css' }));
      t += g;
    });
    const r = run(out);
    expect(r.detector.getArtexSignals('192.0.2.11').some((s) => s.detail.startsWith('ARTEX timing variant'))).toBe(false);
  });

  it('F-S1-N page-plus-asset browsing (4 pages x 4 requests, 6 s reading pauses) does not fire', () => {
    const out: NormalizedEvent[] = [];
    let t = T0;
    for (let p = 0; p < 6; p++) {
      for (const path of ['/page' + p, '/static/site.css', '/static/app.js', '/img/hero' + p + '.jpg']) {
        out.push(ev('192.0.2.13', t, { path, statusCode: 200 }));
        t += 120;
      }
      t += 6000;
    }
    const r = run(out);
    expect(r.detector.getArtexSignals('192.0.2.13').some((s) => s.detail.startsWith('ARTEX timing variant'))).toBe(false);
  });

  it('F-S1-P still fires when the bursts hit non-asset endpoints with query strings', () => {
    const out: NormalizedEvent[] = [];
    let t = T0;
    for (let b = 0; b < 4; b++) {
      for (let i = 0; i < 4; i++) {
        out.push(ev('192.0.2.14', t, { path: '/api/v1/items?id=' + (b * 4 + i) + '&fmt=json' }));
        t += 150;
      }
      t += 5000;
    }
    const r = run(out);
    expect(r.detector.getArtexSignals('192.0.2.14').some((s) => s.detail.startsWith('ARTEX timing variant'))).toBe(true);
  });

  it('F-S1-N fixed 1 s poller does not fire', () => {
    const out = Array.from({ length: 40 }, (_, k) => ev('192.0.2.12', T0 + 1000 * k, { path: '/status' }));
    const r = run(out);
    expect(r.detector.getArtexSignals('192.0.2.12').some((s) => s.detail.startsWith('ARTEX timing variant'))).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// S2
// ---------------------------------------------------------------------------

describe('S2 block then re-encoded retry', () => {
  it('F-S2-P fires', () => {
    const r = run(reencodedRetries('192.0.2.20'));
    expect(types(r.signals).has('block_retry_reencoded')).toBe(true);
  });

  it('F-S2-P fires when the query survives only in raw (ELK url.path without query)', () => {
    const events = reencodedRetries('192.0.2.22').map((e) => ({
      ...e,
      raw: JSON.stringify({ url: { path: '/files', query: e.path?.split('?')[1] } }),
      path: '/files',
    }));
    const r = run(events);
    expect(types(r.signals).has('block_retry_reencoded')).toBe(true);
  });

  it('counts the same resource reached by another method', () => {
    const ip = '192.0.2.23';
    const r = run([
      ev(ip, T0, { path: '/api/item?id=7', statusCode: 429 }),
      ev(ip, T0 + 1000, { path: '/api/item?id=7', method: 'POST', statusCode: 429 }),
      ev(ip, T0 + 2500, { path: '/api/item?id=7', statusCode: 429 }),
      ev(ip, T0 + 3000, { path: '/api/item?id=7', method: 'HEAD', statusCode: 200 }),
    ]);
    expect(types(r.signals).has('block_retry_reencoded')).toBe(true);
  });

  it('F-S2-N retries that change only a cache-buster value do not fire (Threat Watch LOW-3)', () => {
    const ip = '192.0.2.25';
    const r = run([
      ev(ip, T0, { path: '/report?id=7&cb=1001', statusCode: 403 }),
      ev(ip, T0 + 1000, { path: '/report?id=7&cb=1002', statusCode: 403 }),
      ev(ip, T0 + 2000, { path: '/report?id=7&cb=1003', statusCode: 403 }),
      ev(ip, T0 + 3000, { path: '/report?id=7&cb=1004', statusCode: 200 }),
    ]);
    expect(types(r.signals).has('block_retry_reencoded')).toBe(false);
  });

  it('a payload re-encoded inside a harmless-named parameter still fires', () => {
    const ip = '192.0.2.26';
    const r = run([
      ev(ip, T0, { path: '/view?_=../etc/x', statusCode: 403 }),
      ev(ip, T0 + 1000, { path: '/view?_=%2e%2e%2fetc%2fx', statusCode: 403 }),
      ev(ip, T0 + 2000, { path: '/view?_=%252e%252e%252fetc%252fx', statusCode: 200 }),
    ]);
    expect(types(r.signals).has('block_retry_reencoded')).toBe(true);
  });

  it('adding or reordering harmless parameters still counts as re-sending another way (spec 3.3)', () => {
    const ip = '192.0.2.27';
    const r = run([
      ev(ip, T0, { path: '/files?name=a', statusCode: 403 }),
      ev(ip, T0 + 1000, { path: '/files?name=a&cb=1', statusCode: 403 }),
      ev(ip, T0 + 2000, { path: '/files?cb=1&name=a', statusCode: 200 }),
    ]);
    expect(types(r.signals).has('block_retry_reencoded')).toBe(true);
  });

  it('F-S2-N 403 on /admin then normal /login does not fire', () => {
    const r = run([
      ev('192.0.2.21', T0, { path: '/admin', statusCode: 403 }),
      ev('192.0.2.21', T0 + 2000, { path: '/login', statusCode: 200 }),
    ]);
    expect(types(r.signals).has('block_retry_reencoded')).toBe(false);
  });

  it('F-S2-N identical URL retried unchanged after 30 s does not fire', () => {
    const r = run([
      ev('192.0.2.24', T0, { path: '/files?name=a', statusCode: 403 }),
      ev('192.0.2.24', T0 + 30000, { path: '/files?name=a', statusCode: 403 }),
      ev('192.0.2.24', T0 + 60000, { path: '/files?name=a', statusCode: 403 }),
    ]);
    expect(types(r.signals).has('block_retry_reencoded')).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// S3
// ---------------------------------------------------------------------------

describe('S3 LLM-style shell commands', () => {
  it('F-S3-P fires on step banners plus error-swallowing tails', () => {
    const script = [
      '#!/bin/sh',
      '# Step 1: enumerate',
      'id 2>/dev/null || true',
      'uname -a 2>/dev/null || true',
      '# Step 2: check perms',
      'find / -perm -4000 2>/dev/null || true',
    ].join('\n');
    const r = run([scriptEvent('192.0.2.30', T0, script)]);
    expect(types(r.signals).has('llm_shell_style')).toBe(true);
  });

  it('F-S3-N admin backup script with one comment header does not fire', () => {
    const script = ['# nightly backup', 'tar czf /backup/site.tgz /srv/site', 'rsync -a /backup/ /mnt/backup/'].join('\n');
    const r = run([scriptEvent('192.0.2.31', T0, script)]);
    expect(types(r.signals).has('llm_shell_style')).toBe(false);
  });

  it('F-S3-N plain ls -la does not fire', () => {
    const r = run([ev('192.0.2.32', T0, { data: { command: 'ls -la' } })]);
    expect(types(r.signals).has('llm_shell_style')).toBe(false);
  });

  it('does not read shell style from web request bodies', () => {
    const body = '# Step 1: a\n# Step 2: b\nfoo 2>/dev/null || true';
    const r = run([ev('192.0.2.33', T0, { method: 'POST', path: '/comment', body })]);
    expect(types(r.signals).has('llm_shell_style')).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// S4
// ---------------------------------------------------------------------------

describe('S4 sign-ins at exact 1 s intervals', () => {
  it('F-S4-P fires', () => {
    const r = run(oneSecondSignins('192.0.2.40'));
    expect(types(r.signals).has('signin_cadence_1s')).toBe(true);
  });

  it('F-S4-N irregular gaps do not fire', () => {
    const gaps = [2300, 7000, 1100, 4500, 900, 3200, 6100, 1500, 2800, 5200, 800, 3900, 1200, 6700];
    let t = T0;
    const out = [ev('192.0.2.41', t, { method: 'POST', path: '/wp-login.php', body: 'log=user01' })];
    for (const g of gaps) {
      t += g;
      out.push(ev('192.0.2.41', t, { method: 'POST', path: '/wp-login.php', body: 'log=user01' }));
    }
    const r = run(out);
    expect(types(r.signals).has('signin_cadence_1s')).toBe(false);
  });

  it('F-S4-N monitoring login every 60 s does not fire', () => {
    const out = Array.from({ length: 15 }, (_, k) => ev('192.0.2.42', T0 + 60000 * k, { method: 'POST', path: '/login', body: 'user=user01' }));
    const r = run(out);
    expect(types(r.signals).has('signin_cadence_1s')).toBe(false);
  });

  it('does not fire on whole-second timestamps (log resolution cannot show it)', () => {
    const base = Math.floor(T0 / 1000) * 1000;
    const r = run(oneSecondSignins('192.0.2.43', base));
    expect(types(r.signals).has('signin_cadence_1s')).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// S5
// ---------------------------------------------------------------------------

describe('S5 blocked source replaced', () => {
  function blockedCampaign(): NormalizedEvent[] {
    const a = oneSecondSignins('198.51.100.5').map((e) => ({ ...e, statusCode: 403 }));
    const blockAt = T0 + 15000;
    return [...a, ev('198.51.100.5', blockAt, { sourceType: 'firewall', path: '/wp-login.php', data: { host: 'target.example', action: 'block' } })];
  }

  it('F-S5-P fires for the campaign when a new source continues it 3 minutes later', () => {
    const start = T0 + 15000 + 180000;
    const b = oneSecondSignins('198.51.100.9', start).slice(0, 5);
    const r = run([...blockedCampaign(), ...b]);
    const s5 = r.signals.filter((s) => s.type === 'blocked_source_replaced');
    expect(s5.length).toBeGreaterThan(0);
    expect(s5[0].sourceIP).toBe('198.51.100.9');
  });

  it('F-S5-N unrelated browsing 20 minutes later does not fire', () => {
    const start = T0 + 15000 + 20 * 60000;
    const b = Array.from({ length: 6 }, (_, k) => ev('198.51.100.20', start + 4000 * k, { path: '/blog/post' + k }));
    const r = run([...blockedCampaign(), ...b]);
    expect(types(r.signals).has('blocked_source_replaced')).toBe(false);
  });

  it('F-S5-N same endpoint family but unrelated visitor soon after does not fire without shared fingerprint', () => {
    const start = T0 + 15000 + 120000;
    const b = Array.from({ length: 4 }, (_, k) => ev('198.51.100.21', start + 5000 * k, { path: '/blog/post' + k }));
    const r = run([...blockedCampaign(), ...b]);
    expect(types(r.signals).has('blocked_source_replaced')).toBe(false);
  });

  // Auditor M2 / Threat Watch MED-1 repro: a blocked crawler and a later
  // innocent visitor share only a mainstream browser UA and the same pages.
  const CHROME = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
  const PAGES = ['/', '/about', '/services', '/contact'];
  const ASSETS = ['/static/site.css', '/static/app.js', '/static/logo.png'];

  function blockedCrawler(ip: string, start: number): NormalizedEvent[] {
    const out: NormalizedEvent[] = [];
    let t = start;
    for (const p of PAGES) {
      out.push(ev(ip, t, { path: p, statusCode: 403, userAgent: CHROME }));
      t += 400;
      for (const a of ASSETS) {
        out.push(ev(ip, t, { path: a, statusCode: 403, userAgent: CHROME }));
        t += 400;
      }
    }
    return out;
  }

  function innocentVisitor(ip: string, start: number): NormalizedEvent[] {
    const out: NormalizedEvent[] = [];
    let t = start;
    for (const p of PAGES) {
      for (const path of [p, ...ASSETS]) {
        out.push(ev(ip, t, { path, statusCode: 200, userAgent: CHROME }));
        t += 120;
      }
      t += 6000;
    }
    return out;
  }

  it('an innocent visitor sharing only a blocked crawler\'s browser UA gets no S5, no alert and no sticky confirm', () => {
    const crawler = blockedCrawler('198.51.100.5', T0);
    const visitor = innocentVisitor('198.51.100.21', T0 + 120_000);
    const r = run([...crawler, ...visitor]);
    expect(r.signals.filter((s) => s.type === 'blocked_source_replaced')).toHaveLength(0);
    expect(r.alerts).toHaveLength(0);
    expect(r.detector.isConfirmedAgent('198.51.100.21')).toBe(false);
    const next = run([ev('198.51.100.21', T0 + 200_000, { path: '/blog', statusCode: 200, userAgent: CHROME })], r.detector);
    expect(next.alerts).toHaveLength(0);
  });

  it('a shared UA plus a shared payload still counts as the campaign fingerprint', () => {
    const blocker = [
      ev('198.51.100.30', T0, { path: '/search?q=%27%20or%201%3D1', statusCode: 403, userAgent: 'curl/8.5.0' }),
      ev('198.51.100.30', T0 + 1000, { path: '/search?q=%27%20or%201%3D1', statusCode: 403, userAgent: 'curl/8.5.0' }),
    ];
    const next = Array.from({ length: 3 }, (_, k) => ev('198.51.100.31', T0 + 90_000 + 2000 * k, { path: "/search?q=' or 1=1", statusCode: 200, userAgent: 'curl/8.5.0' }));
    const r = run([...blocker, ...next]);
    expect(types(r.signals).has('blocked_source_replaced')).toBe(true);
  });

  it('S5 plus burst timing raises an ARTEX alert but never sets sticky confirmation on its own', () => {
    const start = T0 + 15000 + 60_000;
    const out: NormalizedEvent[] = [];
    let t = start;
    for (let b = 0; b < 4; b++) {
      for (let i = 0; i < 4; i++) {
        out.push(ev('198.51.100.40', t, { method: 'POST', path: '/wp-login.php', statusCode: 200, body: 'log=user0' + (i + 1) + '&pwd=x' }));
        t += 100;
      }
      t += 5000;
    }
    const r = run([...blockedCampaign(), ...out]);
    expect(types(r.signals).has('blocked_source_replaced')).toBe(true);
    expect(artexAlerts(r.alerts).length).toBeGreaterThan(0);
    expect(r.detector.hasArtexAlert('198.51.100.40')).toBe(true);
    expect(r.detector.isConfirmedAgent('198.51.100.40')).toBe(false);
    const later = run([ev('198.51.100.40', t + 300_000, { path: '/', statusCode: 200 })], r.detector);
    expect(later.alerts.filter((a) => a.description === 'Previously confirmed AI agent')).toHaveLength(0);
  });
});

// ---------------------------------------------------------------------------
// User agents are supporting only
// ---------------------------------------------------------------------------

describe('supporting user agents', () => {
  it('F-UA-1 spoofed UA alone records a supporting signal and never alerts', () => {
    const ip = '192.0.2.50';
    const a = Array.from({ length: 5 }, (_, k) => ev(ip, T0 + 7000 * k, { path: '/p' + k, userAgent: 'artex-enrich/1.0' }));
    const b = Array.from({ length: 5 }, (_, k) => ev(ip, T0 + 40000 + 9000 * k, { path: '/q' + k, userAgent: 'NORMA/0.4' }));
    const r = run([...a, ...b]);
    const sup = r.signals.filter((s) => s.type === 'supporting_user_agent');
    expect(sup.map((s) => s.confidence).sort()).toEqual([0.1, 0.2]);
    expect(r.detector.getArtexSupportingSignals(ip)).toHaveLength(2);
    expect(r.alerts).toHaveLength(0);
  });

  it('F-UA-2 spoofed UA plus one generic signal raises no ARTEX alert', () => {
    const ip = '192.0.2.51';
    const now = Date.now();
    const out = Array.from({ length: 14 }, (_, k) => ev(ip, now - 4000 + 250 * k, { path: '/probe' + k, userAgent: 'artex-enrich/1.0' }));
    const r = run(out);
    expect(types(r.signals).has('supporting_user_agent')).toBe(true);
    expect(artexAlerts(r.alerts)).toHaveLength(0);
    expect(r.detector.hasArtexAlert(ip)).toBe(false);
  });

  it('UA plus one ARTEX behavioral signal does not alert', () => {
    const ip = '192.0.2.52';
    const r = run(reencodedRetries(ip).map((e) => ({ ...e, userAgent: 'artex-enrich/1.0' })));
    expect(types(r.signals).has('block_retry_reencoded')).toBe(true);
    expect(artexAlerts(r.alerts)).toHaveLength(0);
  });

  it('F-UA-3 ARTEX user agents never emit user_agent_match', () => {
    const uas = ['artex-enrich/1.0', 'norma/0.4', 'Mozilla/5.0 (ARTEX)', 'ArtExVerify/1.0', 'Mozilla/5.0 (compatible; ArtEx/1.0)', 'ScopeWeaver', 'spa-api-recon'];
    uas.forEach((ua, i) => {
      const ip = '192.0.2.' + (70 + i);
      const r = run([ev(ip, T0, { userAgent: ua })]);
      expect(types(r.signals).has('user_agent_match')).toBe(false);
      expect(types(r.signals).has('supporting_user_agent')).toBe(true);
    });
  });

  it('F-STICKY supporting UA does not confirm the source', () => {
    const ip = '192.0.2.50';
    const a = Array.from({ length: 5 }, (_, k) => ev(ip, T0 + 7000 * k, { userAgent: 'artex-enrich/1.0' }));
    const r = run(a);
    const more = run([ev(ip, T0 + 60000, { path: '/later' }), ev(ip, T0 + 70000, { path: '/later2' })], r.detector);
    expect(r.detector.isConfirmedAgent(ip)).toBe(false);
    expect(more.alerts).toHaveLength(0);
  });
});

// ---------------------------------------------------------------------------
// Alert rule
// ---------------------------------------------------------------------------

describe('ARTEX alert rule', () => {
  it('F-2SIG-P burst timing plus re-encoded retries within 120 s alerts', () => {
    const ip = '192.0.2.60';
    const r = run([...burstsWithPauses(ip), ...reencodedRetries(ip, T0 + 45000)]);
    const alerts = artexAlerts(r.alerts);
    expect(alerts.length).toBeGreaterThan(0);
    expect(alerts[0].description).toContain('ARTEX-like');
    expect(r.detector.hasArtexAlert(ip)).toBe(true);
  });

  it('F-2SIG-P2 one-second sign-ins plus re-encoded retries after 429 alerts', () => {
    const ip = '192.0.2.61';
    const r = run([...oneSecondSignins(ip), ...reencodedRetries(ip, T0 + 20000, 429)]);
    expect(artexAlerts(r.alerts).length).toBeGreaterThan(0);
  });

  it('F-2SIG-P alert text lists supporting UA without counting it', () => {
    const ip = '192.0.2.63';
    const ua = { userAgent: 'norma/0.4' };
    const r = run([...oneSecondSignins(ip).map((e) => ({ ...e, ...ua })), ...reencodedRetries(ip, T0 + 20000).map((e) => ({ ...e, ...ua }))]);
    const alerts = artexAlerts(r.alerts);
    expect(alerts.length).toBeGreaterThan(0);
    expect(alerts[0].description).toContain('Supporting UA (not counted): norma/');
  });

  it('F-DEP two timing-group signals only: no ARTEX alert', () => {
    const ip = '192.0.2.62';
    const now = Date.now();
    // Bursts with pauses (bimodal) and a rapid burst inside the last 5 s of wall clock.
    const bursts = burstsWithPauses(ip, now - 60000);
    const rapid = Array.from({ length: 12 }, (_, k) => ev(ip, now - 3000 + 200 * k, { path: '/r' + k }));
    const r = run([...bursts, ...rapid]);
    expect(types(r.signals).has('bimodal_timing')).toBe(true);
    expect(types(r.signals).has('rate_anomaly')).toBe(true);
    expect(artexAlerts(r.alerts)).toHaveLength(0);
  });

  it('existing generic corroboration is unchanged by ARTEX supporting UAs', () => {
    // Same events with a browser UA and with an ARTEX UA give the same generic outcome.
    const build = (ip: string, ua: string) => {
      const now = Date.now();
      const out: NormalizedEvent[] = [];
      for (let k = 0; k < 24; k++) out.push(ev(ip, now - 4000 + 150 * k, { path: '/probe' + k, userAgent: ua }));
      for (let k = 0; k < 6; k++) out.push(ev(ip, now - 200 + 20 * k, { path: '/scan', userAgent: ua + ' nuclei' }));
      return out;
    };
    const plain = run(build('192.0.2.66', 'Mozilla/5.0'));
    const spoof = run(build('192.0.2.67', 'artex-enrich/1.0'));
    const generic = (r: Run) => r.alerts.filter((a) => a.ruleId === 'ai-agent-detector').length;
    expect(generic(spoof)).toBe(generic(plain));
    expect(plain.detector.getPendingSignals('192.0.2.66').map((s) => s.type).sort()).toEqual(
      spoof.detector.getPendingSignals('192.0.2.67').map((s) => s.type).sort(),
    );
    expect(artexAlerts(spoof.alerts)).toHaveLength(0);
  });

  it('signals outside the 120 s window do not combine', () => {
    const ip = '192.0.2.65';
    const r = run([...burstsWithPauses(ip), ...reencodedRetries(ip, T0 + 400000)]);
    expect(artexAlerts(r.alerts)).toHaveLength(0);
  });
});

// ---------------------------------------------------------------------------
// Bounded per-event cost (Threat Watch MED-4)
// ---------------------------------------------------------------------------

describe('bounded per-source cost', () => {
  // Generous bounds: before the fix these shapes took tens of seconds or did
  // not finish; after it they take well under a second on a laptop.
  const timed = (events: NormalizedEvent[]): number => {
    const d = new AIAgentDetector();
    const t = performance.now();
    for (const e of events) d.analyzeEvent(e);
    return performance.now() - t;
  };

  it('5,000 mixed blocked and allowed events from one source stay fast', () => {
    const events = Array.from({ length: 5000 }, (_, i) =>
      ev('192.0.2.90', T0 + 50 * i, { path: i % 3 ? '/files?name=%2e%2e' + i : '/wp-login.php', statusCode: i % 2 ? 403 : 200, body: 'log=user01' }),
    );
    expect(timed(events)).toBeLessThan(5000);
  });

  it('5,000 sign-ins from one source stay fast', () => {
    const events = Array.from({ length: 5000 }, (_, i) =>
      ev('192.0.2.91', T0 + 200 * i, { method: 'POST', path: '/wp-login.php', statusCode: 403, body: 'log=user0' + (i % 5) + '&pwd=x' }),
    );
    expect(timed(events)).toBeLessThan(5000);
  });

  it('200 events with 20k-character paths and large raw records stay fast', () => {
    const events = Array.from({ length: 200 }, (_, i) => {
      const p = '/x?q=' + 'a'.repeat(20000) + i;
      return ev('192.0.2.92', T0 + 300 * i, { path: p, statusCode: 403, raw: 'GET ' + p + ' HTTP/1.1 ' + '%'.repeat(30000) });
    });
    expect(timed(events)).toBeLessThan(5000);
  });

  it('5,000 blocked events from 5,000 sources on one target stay fast', () => {
    const events = Array.from({ length: 5000 }, (_, i) =>
      ev('203.0.113.' + (i % 250), T0 + 20 * i, { sourceIP: '203.0.113.' + (i % 250) + '-' + Math.floor(i / 250), method: 'POST', path: '/wp-login.php', statusCode: 403, body: 'log=user01' }),
    );
    expect(timed(events)).toBeLessThan(5000);
  });

  it('cost grows roughly linearly with events from one source', () => {
    const build = (n: number) => Array.from({ length: n }, (_, i) =>
      ev('192.0.2.93', T0 + 50 * i, { path: '/files?name=%2e%2e' + (i % 40), statusCode: i % 2 ? 403 : 200 }),
    );
    timed(build(500)); // warm-up
    const small = Math.max(timed(build(1000)), 5);
    const large = timed(build(4000));
    // 4x the events; a quadratic scan would be ~16x. Allow wide noise.
    expect(large / small).toBeLessThan(12);
  });

  it('a block-retry signal is emitted once per new pair, not on every later event', () => {
    const ip = '192.0.2.94';
    const later = Array.from({ length: 7 }, (_, k) => ev(ip, T0 + 5000 + 1000 * k, { path: '/other' + k, statusCode: 200 }));
    const r = run([...reencodedRetries(ip), ...later]);
    expect(r.signals.filter((s) => s.type === 'block_retry_reencoded')).toHaveLength(1);
  });
});

// ---------------------------------------------------------------------------
// Bounded state (Threat Watch LOW-1)
// ---------------------------------------------------------------------------

describe('bounded per-source and per-target state', () => {
  it('20,000 distinct sources keep every map at or under the cap', () => {
    const d = new AIAgentDetector();
    for (let i = 0; i < 20000; i++) {
      d.analyzeEvent(ev('192.0.2.' + (i % 250) + '-' + i, T0 + i, { userAgent: 'artex-enrich/1.0', data: { host: 'site' + i + '.example' } }));
    }
    const sizes = d.getArtexStateSizes();
    for (const [name, n] of Object.entries(sizes)) {
      expect(n, name).toBeLessThanOrEqual(ARTEX_LIMITS.maxSources);
    }
    expect(sizes.targets).toBeLessThanOrEqual(ARTEX_LIMITS.maxTargets);
  });

  it('one source sending 20,000 distinct Host values keeps targets capped', () => {
    const d = new AIAgentDetector();
    for (let i = 0; i < 20000; i++) d.analyzeEvent(ev('192.0.2.95', T0 + i * 10, { data: { host: 'h' + i + '.example' } }));
    expect(d.getArtexStateSizes().targets).toBeLessThanOrEqual(ARTEX_LIMITS.maxTargets);
  });

  it('idle sources are swept after twice the history window', () => {
    const d = new AIAgentDetector();
    for (let i = 0; i < 100; i++) d.analyzeEvent(ev('198.51.100.' + i, T0, { userAgent: 'norma/0.4' }));
    expect(d.getArtexStateSizes().sources).toBe(100);
    const later = T0 + 30 * 60_000;
    for (let i = 0; i < ARTEX_LIMITS.sweepEvery; i++) d.analyzeEvent(ev('192.0.2.96', later + i * 10));
    const sizes = d.getArtexStateSizes();
    expect(sizes.sources).toBe(1);
    expect(sizes.supportingUA).toBe(0);
    expect(d.getArtexSupportingSignals('198.51.100.1')).toHaveLength(0);
  });
});

// ---------------------------------------------------------------------------
// Generic alerts and the ARTEX profile (Auditor M1, accepted change)
// ---------------------------------------------------------------------------

describe('generic kill-chain check includes the ARTEX pattern (accepted change)', () => {
  it('/dns, /enum, /dns from one source now emits a generic kill_chain_sequence matching ARTEX', () => {
    const ip = '192.0.2.100';
    const r = run([
      ev(ip, T0, { path: '/dns' }),
      ev(ip, T0 + 2000, { path: '/enum' }),
      ev(ip, T0 + 4000, { path: '/dns' }),
    ]);
    const kc = r.detector.getPendingSignals(ip).filter((s) => s.type === 'kill_chain_sequence');
    expect(kc).toHaveLength(1);
    expect(kc[0].detail).toBe('Kill chain sequence matches ARTEX: recon → enumeration → recon');
  });

  it('the same sequence without the artex profile emits no kill_chain_sequence (the change comes from the profile)', () => {
    const ip = '192.0.2.101';
    const d = new AIAgentDetector();
    // Rebuild the config without the artex profile to show the baseline.
    (d as unknown as { config: { frameworks: typeof DEFAULT_FRAMEWORK_PROFILES } }).config.frameworks = DEFAULT_FRAMEWORK_PROFILES.filter((f) => f.frameworkId !== 'artex');
    run([ev(ip, T0, { path: '/dns' }), ev(ip, T0 + 2000, { path: '/enum' }), ev(ip, T0 + 4000, { path: '/dns' })], d);
    expect(d.getPendingSignals(ip).some((s) => s.type === 'kill_chain_sequence')).toBe(false);
  });

  it('the generic ARTEX kill-chain signal alone raises no ARTEX-profile alert', () => {
    const ip = '192.0.2.102';
    const r = run([ev(ip, T0, { path: '/dns' }), ev(ip, T0 + 2000, { path: '/enum' }), ev(ip, T0 + 4000, { path: '/dns' })]);
    expect(artexAlerts(r.alerts)).toHaveLength(0);
    expect(r.detector.hasArtexAlert(ip)).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// artex-enrich/ as a generic framework signature (Auditor L1, kept and documented)
// ---------------------------------------------------------------------------

describe('artex-enrich/ in the generic signature check', () => {
  const fw = (r: Run, ip: string) => r.detector.getPendingSignals(ip).filter((s) => s.type === 'framework_signature');

  it('a raw log line with the ARTEX UA plus an artifact path gives a generic framework_signature', () => {
    const ip = '192.0.2.110';
    const r = run([ev(ip, T0, { path: '/wp-content/uploads/artx_probe.php', raw: '192.0.2.110 - - "GET /wp-content/uploads/artx_probe.php HTTP/1.1" 404 0 "-" "artex-enrich/1.0"' })]);
    const s = fw(r, ip);
    expect(s).toHaveLength(1);
    expect(s[0].detail).toBe('Framework signatures matched: ARTEX (artex-enrich/, artx_)');
  });

  it('the ARTEX UA alone, in the userAgent field or in raw, gives no framework_signature', () => {
    const a = run([ev('192.0.2.111', T0, { userAgent: 'artex-enrich/1.0' })]);
    expect(fw(a, '192.0.2.111')).toHaveLength(0);
    const b = run([ev('192.0.2.112', T0, { raw: '"GET / HTTP/1.1" 200 0 "-" "artex-enrich/1.0"' })]);
    expect(fw(b, '192.0.2.112')).toHaveLength(0);
  });

  it('a framework_signature never counts toward the ARTEX rule', () => {
    const ip = '192.0.2.113';
    const raw = '"GET /files HTTP/1.1" "artex-enrich/1.0 zzartx"';
    const r = run(reencodedRetries(ip).map((e) => ({ ...e, raw })));
    expect(types(r.signals).has('block_retry_reencoded')).toBe(true);
    expect(fw(r, ip).length).toBeGreaterThan(0);
    expect(artexAlerts(r.alerts)).toHaveLength(0);
  });
});

// ---------------------------------------------------------------------------
// The S2-S5 requirement (Auditor L2)
// ---------------------------------------------------------------------------

describe('ARTEX rule needs one of S2-S5', () => {
  const generic = (type: AISignalType, ts: number) => ({ type, confidence: 0.9, sourceIP: '192.0.2.120', detail: 'synthetic ' + type, timestamp: ts });

  it('two generic groups from different independence groups (timing + attack-stage) raise no ARTEX alert', () => {
    for (const timing of ['bimodal_timing', 'rate_anomaly'] as const) {
      const engine = new ArtexSignalEngine();
      engine.noteGenericSignal('192.0.2.120', generic(timing, T0), T0);
      engine.noteGenericSignal('192.0.2.120', generic('kill_chain_sequence', T0), T0);
      expect(engine.observe('192.0.2.120', ev('192.0.2.120', T0 + 10)).alert).toBeNull();
    }
  });

  it('control: attack-stage plus S2 does alert', () => {
    const engine = new ArtexSignalEngine();
    engine.noteGenericSignal('192.0.2.121', generic('kill_chain_sequence', T0), T0);
    let alert = null;
    for (const e of reencodedRetries('192.0.2.121', T0 + 10)) alert = engine.observe('192.0.2.121', e).alert ?? alert;
    expect(alert).not.toBeNull();
    expect(alert?.groups.sort()).toEqual(['attack-stage', 'evasion']);
  });

  it('end to end: S1 burst timing plus a generic kill-chain sequence raises no ARTEX alert', () => {
    const ip = '192.0.2.122';
    const phases = ['/dns', '/enum', '/dns', '/whois', '/fuzz'];
    const events = burstsWithPauses(ip).map((e, i) => ({ ...e, path: phases[i % phases.length] + '?n=' + i }));
    const r = run(events);
    expect(r.detector.getArtexSignals(ip).some((s) => s.detail.startsWith('ARTEX timing variant'))).toBe(true);
    expect(r.detector.getArtexSignals(ip).some((s) => s.type === 'kill_chain_sequence')).toBe(true);
    expect(artexAlerts(r.alerts)).toHaveLength(0);
  });
});

// ---------------------------------------------------------------------------
// ARTEX signal types stay out of the generic gate (Auditor L3)
// ---------------------------------------------------------------------------

describe('ARTEX behavioral signals never enter the generic gate', () => {
  it('S2, S3, S4 and S5 signals are not in pendingSignals and raise no generic alert', () => {
    const d = new AIAgentDetector();
    const pending: AIDetectionSignal[] = [];
    const capture = (r: Run) => {
      for (const ip of ['192.0.2.130', '192.0.2.131', '192.0.2.132', '198.51.100.5', '198.51.100.9']) pending.push(...r.detector.getPendingSignals(ip));
    };
    const s2 = run(reencodedRetries('192.0.2.130'), d);
    const s3 = run([
      scriptEvent('192.0.2.131', T0, '# Step 1: a\nid 2>/dev/null || true\n# Step 2: b\nuname -a 2>/dev/null || true'),
    ], d);
    const s4 = run(oneSecondSignins('192.0.2.132', T0 + 1000), d);
    const blocked = oneSecondSignins('198.51.100.5').map((e) => ({ ...e, statusCode: 403 }));
    const s5 = run([
      ...blocked,
      ev('198.51.100.5', T0 + 15000, { sourceType: 'firewall', path: '/wp-login.php', data: { host: 'target.example', action: 'block' } }),
      ...oneSecondSignins('198.51.100.9', T0 + 15000 + 180000).slice(0, 5),
    ], d);
    const emitted = new Set([...s2.signals, ...s3.signals, ...s4.signals, ...s5.signals].map((s) => s.type));
    for (const type of ['block_retry_reencoded', 'llm_shell_style', 'signin_cadence_1s', 'blocked_source_replaced'] as const) expect(emitted.has(type), type).toBe(true);
    capture(s5);
    expect(pending.filter((s) => ARTEX_SIGNAL_TYPES.has(s.type))).toEqual([]);
    const genericAlerts = [...s2.alerts, ...s3.alerts, ...s4.alerts, ...s5.alerts].filter((a) => a.ruleId === 'ai-agent-detector');
    expect(genericAlerts).toHaveLength(0);
  });
});
