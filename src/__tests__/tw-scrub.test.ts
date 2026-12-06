/**
 * Credential-shape scrub coverage for captured agent text (Threat_Watch #10 r1 L2). Both copies, the pool's
 * scrubNotes and the swarm's scrubText, must mask every sample. All values are placeholders.
 */
import { describe, it, expect } from 'vitest';
import { scrubNotes } from '../agent/local-agents.js';

const SAMPLES: Record<string, { text: string; secret: RegExp }> = {
  awsKeyId: { text: 'id AKIAABCDEFGHIJKLMNOP end', secret: /AKIAABCDEFGHIJKLMNOP/ },
  awsSessionKeyId: { text: 'id ASIAABCDEFGHIJKLMNOP end', secret: /ASIAABCDEFGHIJKLMNOP/ },
  jwtShape: { text: 'tok eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJlMTIzNDU2 end', secret: /c2lnbmF0dXJl|eyJzdWIi/ },
  pemBlock: { text: '-----BEGIN PRIVATE KEY-----\nQUJDREVGR0hJSktMTU5PUA==\n-----END PRIVATE KEY-----\nafter', secret: /QUJDREVG/ },
  pemTruncated: { text: 'x\n-----BEGIN OPENSSH PRIVATE KEY-----\nQUJDREVGR0hJSktMTU5PUA==\nQUJD', secret: /QUJDREVG/ },
  ghFine: { text: 'github_pat_11ABCDEFG0123456789_abcdefghijklmnopqrstuvwxyz', secret: /github_pat_11|abcdefghijklmnop/ },
  ghClassic: { text: 'ghs_PLACEHOLDER0123456789abcdef', secret: /PLACEHOLDER0123/ },
  urlUserinfo: { text: 'https://user:hunter2pass@host.example.invalid/x', secret: /hunter2pass/ },
  passwordSpace: { text: 'password: two words here', secret: /two words/ },
  quotedJson: { text: '{"api_key": "PLACEHOLDER value", "file": "lib/a.js"}', secret: /PLACEHOLDER value/ },
  slackWebhook: { text: 'https://hooks.slack.com/services/T000/B000/XXXXXXXXXXXXXXXX', secret: /XXXXXXXXXXXXXXXX/ },
  bearer: { text: 'Authorization: Bearer abcdefgh12345678', secret: /abcdefgh12345678/ },
  keyEq: { text: 'api_key=abc123def456', secret: /abc123def456/ },
  hex40: { text: 'value 0123456789abcdef0123456789abcdef01234567', secret: /0123456789abcdef0123/ },
};

describe('scrub coverage (TW #10 L2)', () => {
  it.each(Object.entries(SAMPLES))('%s is masked by both copies', async (_k, { text, secret }) => {
    const m: { scrubText: (t: string) => string } = await import('../../scripts/cli-swarm.mjs' as string);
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
  });

  it('the two copies agree on every sample', async () => {
    const m: { scrubText: (t: string) => string } = await import('../../scripts/cli-swarm.mjs' as string);
    for (const { text } of Object.values(SAMPLES)) expect(m.scrubText(text)).toBe(scrubNotes(text));
  });
});
