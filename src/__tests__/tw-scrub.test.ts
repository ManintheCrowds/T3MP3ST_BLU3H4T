/**
 * Credential-shape scrub coverage for captured agent text (Threat_Watch #10 r1 L2). Both copies, the pool's
 * scrubNotes and the swarm's scrubText, must mask every sample. All values are placeholders.
 */
import { describe, it, expect } from 'vitest';
import { scrubNotes, capScrubInput } from '../agent/local-agents.js';

// Every sample is a placeholder, assembled from fragments at run time so the source never holds a
// credential-shaped literal (a secret scanner over this file stays quiet; see .gitleaksignore for the
// commit that first added them as literals).
const j = (...parts: string[]): string => parts.join('');
const esc = (t: string): RegExp => new RegExp(t.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
const AWS_ID = j('AK', 'IA', 'ABCDEFGHIJKLMNOP');
const AWS_SESSION_ID = j('AS', 'IA', 'ABCDEFGHIJKLMNOP');
const PEM_BODY = j('QUJDREVGR0hJ', 'SktMTU5PUA==');
const PEM_LABEL = j('PRIVATE', ' KEY');
const API_KEY_VALUE = j('abc123', 'def456');

const SAMPLES: Record<string, { text: string; secret: RegExp }> = {
  awsKeyId: { text: `id ${AWS_ID} end`, secret: esc(AWS_ID) },
  awsSessionKeyId: { text: `id ${AWS_SESSION_ID} end`, secret: esc(AWS_SESSION_ID) },
  jwtShape: { text: j('tok eyJhbGciOiJIUzI1NiJ9', '.eyJzdWIiOiJ4In0', '.c2lnbmF0dXJlMTIzNDU2 end'), secret: /c2lnbmF0dXJl|eyJzdWIi/ },
  pemBlock: { text: `-----BEGIN ${PEM_LABEL}-----\n${PEM_BODY}\n-----END ${PEM_LABEL}-----\nafter`, secret: /QUJDREVG/ },
  pemTruncated: { text: `x\n-----BEGIN OPENSSH ${PEM_LABEL}-----\n${PEM_BODY}\nQUJD`, secret: /QUJDREVG/ },
  ghFine: { text: j('github_', 'pat_', '11ABCDEFG0123456789_abcdefghijklmnopqrstuvwxyz'), secret: /github_pat_11|abcdefghijklmnop/ },
  ghClassic: { text: j('ghs', '_PLACEHOLDER0123456789abcdef'), secret: /PLACEHOLDER0123/ },
  urlUserinfo: { text: 'https://user:hunter2pass@host.example.invalid/x', secret: /hunter2pass/ },
  passwordSpace: { text: 'password: two words here', secret: /two words/ },
  quotedJson: { text: '{"api_key": "PLACEHOLDER value", "file": "lib/a.js"}', secret: /PLACEHOLDER value/ },
  slackWebhook: { text: j('https://hooks.slack.com', '/services/T000/B000/XXXXXXXXXXXXXXXX'), secret: /XXXXXXXXXXXXXXXX/ },
  bearer: { text: 'Authorization: Bearer abcdefgh12345678', secret: /abcdefgh12345678/ },
  keyEq: { text: j('api_key', '=', API_KEY_VALUE), secret: esc(API_KEY_VALUE) },
  googleKey: { text: j('goog AI', 'za', 'SyA12345', '67890abcde', 'fghijklmno', 'pqrstuv end'), secret: /zaSyA1234567890/ },
  gitlabPat: { text: j('tok gl', 'pat-abcdefghij0123456789 end'), secret: /abcdefghij0123456789/ },
  npmToken: { text: j('tok npm', '_abcdefghijklmnopqrstuvwxyz0123456789 end'), secret: /abcdefghijklmnopqrstuvwxyz0123456789/ },
  doToken: { text: j('tok do', 'p_v1_', '0123456789abcdef'.repeat(4), ' end'), secret: /0123456789abcdef0123/ },
  googleOauth: { text: j('tok ya', '29.a0AbCdEfGhIjKlMnOpQrStUvWxYz0123456789 end'), secret: /a0AbCdEfGhIjKl/ },
  bareAwsSecret: { text: j('secret wJalrXUtnFEMI/K7MDENG/', 'bPxRfiCYEXAMPLEKEY', ' end'), secret: /wJalrXUtnFEMI/ },
  authToken: { text: 'Authorization: Token abcdef0123456789zz', secret: /abcdef0123456789zz/ },
  cookie: { text: 'GET / HTTP/1.1\nCookie: session=PLACEHOLDERsession; theme=dark\nHost: a', secret: /PLACEHOLDERsession/ },
  setCookie: { text: 'Set-Cookie: sid=PLACEHOLDERsid; Path=/; HttpOnly', secret: /PLACEHOLDERsid/ },
  hex40: { text: 'value 0123456789abcdef0123456789abcdef01234567', secret: /0123456789abcdef0123/ },
};

describe('scrub coverage (TW #10 L2)', () => {
  it.each(Object.entries(SAMPLES))('%s is masked by both copies', async (_k, { text, secret }) => {
    const m: { scrubText: (t: string) => string } = await import('../../scripts/cli-swarm.mjs' as string);
    expect(text).toMatch(secret); // the check is not vacuous: the secret is really in the input
    for (const out of [scrubNotes(text), m.scrubText(text)]) {
      expect(out).not.toMatch(secret);
      expect(out).toMatch(/\[redacted/);
    }
  });

  it('keeps ordinary text, and the non-secret fields next to a quoted secret', async () => {
    const m: { scrubText: (t: string) => string } = await import('../../scripts/cli-swarm.mjs' as string);
    const plain = 'eval(userInput) at lib/a.js line 2; short hex deadbeef';
    expect(scrubNotes(plain)).toBe(plain);
    expect(m.scrubText(plain)).toBe(plain);
    expect(scrubNotes(SAMPLES.quotedJson.text)).toContain('"file": "lib/a.js"');
    // the 40-character shape needs upper, lower and a digit: a plain identifier or a 40-hex git sha is not mistaken for it
    for (const t of ['someVeryLongIdentifierWithoutDigitsAtAllxx', 'src/agent/local-agents/aaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'Host: example.invalid', 'cookies are mentioned here']) expect(scrubNotes(t), t).toBe(t);
  });

  it('the two copies agree on every sample', async () => {
    const m: { scrubText: (t: string) => string } = await import('../../scripts/cli-swarm.mjs' as string);
    for (const { text } of Object.values(SAMPLES)) expect(m.scrubText(text)).toBe(scrubNotes(text));
  });
});

describe('scrub cost is linear (Auditor #10 r2 M-1)', () => {
  // runs of separator-heavy or keyword-heavy text that made the widened label regex quadratic
  const UNITS = ['a-', 'key', 'key-', 'eyJ-', 'eyJ', 'a.', 'a_', 'a:', 'Bearer ', 'secret ', 'xox-', 'sk-', 'http://a:', ' ', 'key=', '0123456789abcdef', '-----BEGIN -----', 'AIza', 'glpat-', 'npm_', 'ya29.', 'Cookie: ', 'Authorization: Token ', 'aA0', 'aA0+'];
  const run = (u: string, n: number): string => u.repeat(Math.ceil(n / u.length)).slice(0, n);
  const best = (f: () => unknown): number => {
    let b = Infinity;
    for (let i = 0; i < 3; i++) { const t0 = performance.now(); f(); b = Math.min(b, performance.now() - t0); }
    return b;
  };

  it.each(UNITS)('256 KB of %j finishes well under 100 ms in both copies', async (u) => {
    const m: { scrubText: (t: string, n?: number) => string } = await import('../../scripts/cli-swarm.mjs' as string);
    const text = run(u, 256 * 1024);
    expect(best(() => scrubNotes(text))).toBeLessThan(100);
    expect(best(() => m.scrubText(text))).toBeLessThan(100);
  });

  it.each(UNITS)('the regexes alone are linear: 64 KB of %j (the input cap) stays under 100 ms', async (u) => {
    const m: { scrubText: (t: string, n?: number) => string } = await import('../../scripts/cli-swarm.mjs' as string);
    const text = run(u, 64 * 1024);
    // a large keep size lifts the input cap to the whole text, so this times the regexes themselves
    expect(best(() => scrubNotes(text, 70_000))).toBeLessThan(100);
    expect(best(() => m.scrubText(text, 70_000))).toBeLessThan(100);
  });

  it('only a bounded tail is scrubbed, and a secret in that tail is still masked', async () => {
    const m: { scrubText: (t: string, n?: number) => string } = await import('../../scripts/cli-swarm.mjs' as string);
    const secret = j('api_ke', 'y=PLACEHOLDER');
    expect(capScrubInput('x'.repeat(1_000_000), 2000)).toHaveLength(65_536);
    expect(capScrubInput('short', 2000)).toBe('short');
    const big = `${'z'.repeat(500_000)}\n${secret}`;
    for (const out of [scrubNotes(big), m.scrubText(big)]) {
      expect(out).toContain('[redacted]');
      expect(out).not.toContain('PLACEHOLDER');
    }
  });

  it('the label match keeps a prefix before the keyword, as before', async () => {
    const m: { scrubText: (t: string) => string } = await import('../../scripts/cli-swarm.mjs' as string);
    const t = j('my-service_api', '_key', ' = ', 'two words');
    expect(scrubNotes(t)).toBe('my-service_api_key=[redacted]');
    expect(m.scrubText(t)).toBe('my-service_api_key=[redacted]');
  });
});
