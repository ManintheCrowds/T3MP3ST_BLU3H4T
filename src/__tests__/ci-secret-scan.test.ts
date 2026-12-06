/**
 * The CI secret scan stays pinned and range-scoped (Threat_Watch #10 r1 S10). Text checks on the workflow,
 * so a later edit that floats the version, drops the checksum or scans nothing fails here.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'fs';
import { resolve } from 'path';

const wf = readFileSync(resolve(__dirname, '../../.github/workflows/ci.yml'), 'utf8');
const job = wf.slice(wf.indexOf('\n  secrets:'));

describe('CI gitleaks job (TW #10 S10)', () => {
  it('runs on pull_request and push', () => {
    expect(wf).toMatch(/^on:\n {2}pull_request:\n {2}push:/m);
    expect(wf).toContain('\n  secrets:\n');
  });

  it('pins gitleaks by exact version and sha256, and verifies the download', () => {
    expect(job).toMatch(/GITLEAKS_VERSION: \d+\.\d+\.\d+\n/);
    expect(job).toMatch(/GITLEAKS_SHA256: [0-9a-f]{64}\n/);
    expect(job).toContain('sha256sum -c -');
    expect(job).not.toMatch(/releases\/latest|gitleaks-action|GITLEAKS_VERSION: latest/);
  });

  it('fetches full history and scans only the PR or push range, failing on a leak', () => {
    expect(job).toMatch(/fetch-depth: 0/);
    expect(job).toContain('github.event.pull_request.base.sha');
    expect(job).toContain('range="${BASE_SHA}..${HEAD_SHA}"');
    expect(job).toMatch(/gitleaks" git --no-banner --redact --exit-code 1 --log-opts="\$\{range\}"/);
  });

  it('has read-only token permissions and a pinned checkout', () => {
    expect(job).toMatch(/permissions:\n\s+contents: read/);
    expect(job).toMatch(/actions\/checkout@[0-9a-f]{40}/);
  });

  it('every ignore entry is a full commit:file:rule:line fingerprint', () => {
    const ignore = readFileSync(resolve(__dirname, '../../.gitleaksignore'), 'utf8').split('\n').filter((l) => l && !l.startsWith('#'));
    expect(ignore.length).toBeGreaterThan(0);
    for (const l of ignore) expect(l).toMatch(/^[0-9a-f]{40}:[^:\s]+:[a-z0-9-]+:\d+$/);
  });
});
