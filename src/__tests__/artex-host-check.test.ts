/**
 * ARTEX operator-host check — recorded synthetic snapshots from the Threat
 * Watch spec (Dec 14, 2026), section 7.2. No sockets are opened.
 */

import { describe, it, expect } from 'vitest';
import { classifyHostSnapshot, ARTEX_FAVICON_SHA256 } from '../detection/artex-host-check.js';
import type { HostSnapshot } from '../detection/artex-host-check.js';

const kanbanHealth = { status: 200, json: { status: 'ok', service: 'harness-kanban' } };

describe('Harness Kanban exclusion on 8787', () => {
  it('H-KB-1 Kanban container look-alike is KNOWN_SERVICE', () => {
    const s: HostSnapshot = {
      host: 'host-a.example',
      listeners: [{
        address: '0.0.0.0', port: 8787, containerName: 'harness-kanban',
        responses: { health: kanbanHealth, apiHealth: { status: 404 }, root: { status: 200, title: 'Harness Kanban' }, favicon: { status: 404 } },
      }],
    };
    expect(classifyHostSnapshot(s).verdict).toBe('KNOWN_SERVICE');
  });

  it('H-KB-2 Kanban run by uvicorn locally is KNOWN_SERVICE', () => {
    const s: HostSnapshot = {
      listeners: [{
        address: '127.0.0.1', port: 8787, processName: 'python',
        commandLine: 'python -m uvicorn app.main:app --host 127.0.0.1 --port 8787',
        cwd: '/srv/checkout/local-proto/services/harness-kanban',
        responses: { health: kanbanHealth },
      }],
    };
    expect(classifyHostSnapshot(s).verdict).toBe('KNOWN_SERVICE');
  });

  it('H-KB-3 Kanban answer with unknown process is REVIEW', () => {
    const s: HostSnapshot = { listeners: [{ address: '127.0.0.1', port: 8787, responses: { health: kanbanHealth } }] };
    expect(classifyHostSnapshot(s).verdict).toBe('REVIEW');
  });

  it('H-KB-4 8787 reused by something else is REVIEW', () => {
    const s: HostSnapshot = {
      listeners: [{ address: '127.0.0.1', port: 8787, processName: 'python', responses: { health: { status: 404 }, apiHealth: { status: 200, json: { ok: true } } } }],
    };
    expect(classifyHostSnapshot(s).verdict).toBe('REVIEW');
  });

  it('Kanban health plus an ARTEX marker is not excluded', () => {
    const s: HostSnapshot = {
      listeners: [{
        address: '127.0.0.1', port: 8787, containerName: 'harness-kanban',
        responses: { health: kanbanHealth, favicon: { status: 200, sha256: ARTEX_FAVICON_SHA256 } },
      }],
    };
    expect(classifyHostSnapshot(s).verdict).toBe('ARTEX_LIKELY');
  });

  it('uvicorn without the kanban directory is not excluded', () => {
    const s: HostSnapshot = {
      listeners: [{ address: '127.0.0.1', port: 8787, commandLine: 'python -m uvicorn app.main:app', cwd: '/srv/other', responses: { health: kanbanHealth } }],
    };
    expect(classifyHostSnapshot(s).verdict).toBe('REVIEW');
  });

  it('Kanban on a non-candidate port is not inspected (NO_LISTENER); on candidate port 8790 it is KNOWN_SERVICE', () => {
    const s: HostSnapshot = { listeners: [{ address: '127.0.0.1', port: 9001, containerName: 'harness-kanban', responses: { health: kanbanHealth } }] };
    // Not a candidate port and not artex-named: nothing to inspect.
    expect(classifyHostSnapshot(s).verdict).toBe('NO_LISTENER');
    const moved: HostSnapshot = { listeners: [{ address: '127.0.0.1', port: 8790, containerName: 'harness-kanban', responses: { health: kanbanHealth } }] };
    expect(classifyHostSnapshot(moved).verdict).toBe('KNOWN_SERVICE');
  });
});

describe('Harness Kanban owner match is exact (Auditor L4)', () => {
  const at = (extra: Record<string, string>) => classifyHostSnapshot({ listeners: [{ address: '127.0.0.1', port: 8787, ...extra, responses: { health: kanbanHealth } }] }).verdict;

  it('a container name that only contains harness-kanban is not the owner', () => {
    expect(at({ containerName: 'evil-harness-kanban-proxy' })).toBe('REVIEW');
  });

  it('an image whose last path segment is not exactly harness-kanban is not the owner', () => {
    expect(at({ image: 'registry.example/harness-kanban-fork:1' })).toBe('REVIEW');
    expect(at({ image: 'registry.example/harness-kanban/sidecar:1' })).toBe('REVIEW');
  });

  it('the exact container name or image name is the owner', () => {
    expect(at({ containerName: 'harness-kanban' })).toBe('KNOWN_SERVICE');
    expect(at({ containerName: '/harness-kanban' })).toBe('KNOWN_SERVICE');
    expect(at({ image: 'harness-kanban' })).toBe('KNOWN_SERVICE');
    expect(at({ image: 'registry.example/team/harness-kanban:1.2' })).toBe('KNOWN_SERVICE');
    expect(at({ image: 'registry.example/harness-kanban@sha256:' + 'a'.repeat(64) })).toBe('KNOWN_SERVICE');
  });
});

describe('ARTEX console indicators', () => {
  it('H-AX-1 console on default port is ARTEX_LIKELY (high)', () => {
    const s: HostSnapshot = {
      listeners: [{
        address: '127.0.0.1', port: 8787, processName: 'artex',
        responses: { apiHealth: { status: 200, json: { ok: true, service: 'artex', version: 'x' } }, root: { status: 200, title: 'ARTEX: Autonomous Penetration Testing Console' } },
      }],
    };
    const r = classifyHostSnapshot(s);
    expect(r.verdict).toBe('ARTEX_LIKELY');
    expect(r.findings[0].strength).toBe('high');
  });

  it('H-AX-2 console moved to another port still alerts', () => {
    const s: HostSnapshot = {
      listeners: [{ address: '127.0.0.1', port: 9443, processName: 'artex', responses: { favicon: { status: 200, sha256: ARTEX_FAVICON_SHA256 } } }],
    };
    expect(classifyHostSnapshot(s).verdict).toBe('ARTEX_LIKELY');
  });

  it('H-AX-2b console moved to 443 is found by process name', () => {
    const s: HostSnapshot = { listeners: [{ address: '127.0.0.1', port: 443, processName: 'artex' }] };
    expect(classifyHostSnapshot(s).verdict).toBe('ARTEX_LIKELY');
  });

  it('H-AX-3 renamed fork on 8790 with the ARTEX favicon is ARTEX_LIKELY', () => {
    const s: HostSnapshot = {
      listeners: [{ address: '127.0.0.1', port: 8790, processName: 'console-svc', responses: { root: { status: 200, title: 'Dashboard' }, favicon: { status: 200, sha256: ARTEX_FAVICON_SHA256 } } }],
    };
    expect(classifyHostSnapshot(s).verdict).toBe('ARTEX_LIKELY');
  });

  it('H-AX-4 unauthenticated health with only ok is REVIEW', () => {
    const s: HostSnapshot = {
      listeners: [{ address: '127.0.0.1', port: 8787, responses: { apiHealth: { status: 200, json: { ok: true } }, root: { status: 200, title: 'Login' } } }],
    };
    expect(classifyHostSnapshot(s).verdict).toBe('REVIEW');
  });

  it('H-AX-5 recording proxy on 8788 owned by artex is ARTEX_LIKELY', () => {
    const s: HostSnapshot = { listeners: [{ address: '127.0.0.1', port: 8788, processName: 'artex', responses: { root: { status: 407 } } }] };
    expect(classifyHostSnapshot(s).verdict).toBe('ARTEX_LIKELY');
  });

  it('H-AX-6 8788 proxy with unknown process is REVIEW', () => {
    const s: HostSnapshot = { listeners: [{ address: '127.0.0.1', port: 8788, responses: { root: { status: 407 } } }] };
    expect(classifyHostSnapshot(s).verdict).toBe('REVIEW');
  });

  it('8790 listener with no fingerprint either way is REVIEW', () => {
    const s: HostSnapshot = { listeners: [{ address: '127.0.0.1', port: 8790, processName: 'node', responses: { root: { status: 200, title: 'App' } } }] };
    expect(classifyHostSnapshot(s).verdict).toBe('REVIEW');
  });

  it('em-dash ARTEX title is a strong marker', () => {
    const s: HostSnapshot = { listeners: [{ address: '127.0.0.1', port: 8787, responses: { root: { status: 200, title: 'ARTEX — Autonomous Penetration Testing Console' } } }] };
    expect(classifyHostSnapshot(s).verdict).toBe('ARTEX_LIKELY');
  });
});

describe('process-table join and recorded markers on any port (Auditor M3)', () => {
  it('a process named artex in the process table on 9443 is ARTEX_LIKELY, not NO_LISTENER', () => {
    const s: HostSnapshot = { listeners: [{ address: '127.0.0.1', port: 9443, pid: 42 }], processes: [{ pid: 42, name: 'artex' }] };
    const r = classifyHostSnapshot(s);
    expect(r.verdict).toBe('ARTEX_LIKELY');
    expect(r.findings[0].port).toBe(9443);
    expect(r.findings[0].markers.join(' ')).toContain('artex');
  });

  it('a process named artex in the process table on 8787 is ARTEX_LIKELY, not REVIEW', () => {
    const s: HostSnapshot = { listeners: [{ address: '127.0.0.1', port: 8787, pid: 43 }], processes: [{ pid: 43, name: 'artex' }] };
    expect(classifyHostSnapshot(s).verdict).toBe('ARTEX_LIKELY');
  });

  it('the process-table name counts even when the listener carries a different name', () => {
    const s: HostSnapshot = { listeners: [{ address: '127.0.0.1', port: 9443, pid: 44, processName: 'svc' }], processes: [{ pid: 44, name: 'svc', commandLine: '/opt/tools/artex -addr :9443' }] };
    expect(classifyHostSnapshot(s).verdict).toBe('ARTEX_LIKELY');
  });

  it('a renamed console on 9443 with the recorded ARTEX favicon is ARTEX_LIKELY', () => {
    const s: HostSnapshot = { listeners: [{ address: '127.0.0.1', port: 9443, pid: 45, processName: 'svc', responses: { favicon: { status: 200, sha256: ARTEX_FAVICON_SHA256 } } }] };
    expect(classifyHostSnapshot(s).verdict).toBe('ARTEX_LIKELY');
  });

  it('a renamed console on 8443 with the recorded ARTEX title is ARTEX_LIKELY', () => {
    const s: HostSnapshot = { listeners: [{ address: '127.0.0.1', port: 8443, processName: 'svc', responses: { root: { status: 200, title: 'ARTEX: Autonomous Penetration Testing Console' } } }] };
    expect(classifyHostSnapshot(s).verdict).toBe('ARTEX_LIKELY');
  });

  it('a recorded /api/health service=artex on a non-candidate port is ARTEX_LIKELY', () => {
    const s: HostSnapshot = { listeners: [{ address: '127.0.0.1', port: 9000, processName: 'svc', responses: { apiHealth: { status: 200, json: { ok: true, service: 'artex' } } } }] };
    expect(classifyHostSnapshot(s).verdict).toBe('ARTEX_LIKELY');
  });

  it('an unrelated listener on a non-candidate port with no markers stays NO_LISTENER', () => {
    const s: HostSnapshot = {
      listeners: [{ address: '127.0.0.1', port: 9443, pid: 46, responses: { root: { status: 200, title: 'App' }, favicon: { status: 200, sha256: '0'.repeat(64) } } }],
      processes: [{ pid: 46, name: 'node' }],
    };
    expect(classifyHostSnapshot(s).verdict).toBe('NO_LISTENER');
  });

  it('never returns NO_LISTENER while an artex-named process exists', () => {
    const shapes: HostSnapshot[] = [
      { listeners: [], processes: [{ pid: 47, name: 'artex' }] },
      { listeners: [{ address: '127.0.0.1', port: 9100, pid: 48 }], processes: [{ pid: 48, name: 'artex' }] },
      { listeners: [{ address: '127.0.0.1', port: 9100, pid: 49 }], processes: [{ pid: 50, name: 'artex' }] },
    ];
    for (const s of shapes) expect(classifyHostSnapshot(s).verdict).not.toBe('NO_LISTENER');
  });
});

describe('absence and stopped containers', () => {
  it('H-NONE nothing there is NO_LISTENER, reported as not clean', () => {
    const s: HostSnapshot = { listeners: [{ address: '0.0.0.0', port: 8080, processName: 'nginx' }], containers: [] };
    const r = classifyHostSnapshot(s);
    expect(r.verdict).toBe('NO_LISTENER');
    expect(r.note).toContain('no local listener found');
  });

  it('H-IMG stopped artex container is REVIEW', () => {
    const s: HostSnapshot = { listeners: [], containers: [{ name: 'old-scan', image: 'ghcr.io/baarai/artex:latest', running: false }] };
    expect(classifyHostSnapshot(s).verdict).toBe('REVIEW');
  });

  it('output does not carry response bodies', () => {
    const s: HostSnapshot = { listeners: [{ address: '127.0.0.1', port: 8787, processName: 'artex', responses: { apiHealth: { status: 200, json: { ok: true, service: 'artex', secretish: 'do-not-copy' } } } }] };
    expect(JSON.stringify(classifyHostSnapshot(s))).not.toContain('do-not-copy');
  });
});
