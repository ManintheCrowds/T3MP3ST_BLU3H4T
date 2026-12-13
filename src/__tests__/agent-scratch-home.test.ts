/**
 * A spawned agent runs with a SCRATCH HOME (Threat_Watch #10 r2 N-9): the real home's credential files
 * (placeholders here) are not reachable, the agent's own login entries are, and the scratch home is removed.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, mkdirSync, writeFileSync, chmodSync, rmSync, readFileSync, existsSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { runLocalAgent, localAgentChat } from '../agent/local-agents.js';

const posix = process.platform !== 'win32';

describe.skipIf(!posix)('agent spawns get a scratch HOME (TW #10 r2 N-9)', () => {
  let root: string; let realHome: string; let bin: string; let dump: string;
  const saved: Record<string, string | undefined> = {};
  const touched = ['PATH', 'T3MP3ST_AGENT_HOME', 'T3MP3ST_AGENT_REAL_HOME', 'CLAUDE_CONFIG_DIR'];

  beforeAll(() => {
    for (const k of touched) saved[k] = process.env[k];
    root = mkdtempSync(join(tmpdir(), 't3mp3st-home-'));
    realHome = join(root, 'real-home'); bin = join(root, 'bin'); dump = join(root, 'dump');
    for (const d of [realHome, bin, dump, join(realHome, '.ssh'), join(realHome, '.aws'), join(realHome, '.config', 'gh'), join(realHome, '.claude'), join(realHome, '.codex')]) mkdirSync(d, { recursive: true });
    writeFileSync(join(realHome, '.ssh', 'id_placeholder'), 'PLACEHOLDER-ssh-key');
    writeFileSync(join(realHome, '.aws', 'credentials'), 'PLACEHOLDER-aws');
    writeFileSync(join(realHome, '.config', 'gh', 'hosts.yml'), 'PLACEHOLDER-gh');
    writeFileSync(join(realHome, '.claude', 'login'), 'PLACEHOLDER-claude-login');
    writeFileSync(join(realHome, '.claude.json'), '{"PLACEHOLDER":1}');
    writeFileSync(join(realHome, '.codex', 'auth'), 'PLACEHOLDER-codex-login');
    for (const name of ['claude', 'codex']) {
      const p = join(bin, name);
      writeFileSync(p, `#!/bin/sh
d="${dump}/${name}"; mkdir -p "$d"
printf '%s' "$HOME" > "$d/home"
ls -A "$HOME" > "$d/ls"
for f in .ssh/id_placeholder .aws/credentials .config/gh/hosts.yml .claude/login .claude.json .codex/auth; do
  if [ -r "$HOME/$f" ]; then echo "$f" >> "$d/readable"; fi
done
: > "$d/readable.done"
[ -t 0 ] || cat > /dev/null
echo '["ok"]'
`);
      chmodSync(p, 0o755);
    }
    process.env.PATH = `${bin}:${saved.PATH}`;
    process.env.T3MP3ST_AGENT_HOME = realHome;
    delete process.env.T3MP3ST_AGENT_REAL_HOME;
    delete process.env.CLAUDE_CONFIG_DIR;
  });
  afterAll(() => {
    for (const k of touched) { if (saved[k] === undefined) delete process.env[k]; else process.env[k] = saved[k]; }
    rmSync(root, { recursive: true, force: true });
  });

  const readable = (name: string): string[] => (existsSync(join(dump, name, 'readable')) ? readFileSync(join(dump, name, 'readable'), 'utf8').split('\n').filter(Boolean) : []);

  it('runLocalAgent: credential files under the real home are unreachable, the claude login is reachable, the scratch home is removed', async () => {
    rmSync(join(dump, 'claude'), { recursive: true, force: true });
    const r = await runLocalAgent('claude', 'hello', { timeoutMs: 10000 });
    expect(r.ok).toBe(true);
    const home = readFileSync(join(dump, 'claude', 'home'), 'utf8');
    expect(home).not.toBe(realHome);
    expect(home).toContain('t3mp3st-agent-');
    expect(readable('claude').sort()).toEqual(['.claude.json', '.claude/login']);
    expect(readFileSync(join(dump, 'claude', 'ls'), 'utf8').split('\n').filter(Boolean).sort()).toEqual(['.claude', '.claude.json']);
    expect(existsSync(home)).toBe(false);
    expect(existsSync(join(realHome, '.claude', 'login')), 'removing the scratch home must not delete the real login').toBe(true);
  });

  it('localAgentChat with codex: only the codex login is reachable', async () => {
    rmSync(join(dump, 'codex'), { recursive: true, force: true });
    await localAgentChat('codex', 'hello', { timeoutMs: 10000 }).catch(() => undefined);
    expect(readable('codex')).toEqual(['.codex/auth']);
    expect(readFileSync(join(dump, 'codex', 'home'), 'utf8')).not.toBe(realHome);
    expect(existsSync(join(realHome, '.codex', 'auth'))).toBe(true);
  });

  it('T3MP3ST_AGENT_REAL_HOME=1 is the documented opt-out: the real home is used', async () => {
    rmSync(join(dump, 'claude'), { recursive: true, force: true });
    process.env.T3MP3ST_AGENT_REAL_HOME = '1';
    try { await runLocalAgent('claude', 'hello', { timeoutMs: 10000 }); } finally { delete process.env.T3MP3ST_AGENT_REAL_HOME; }
    expect(readFileSync(join(dump, 'claude', 'home'), 'utf8')).toBe(realHome);
    expect(readable('claude')).toContain('.ssh/id_placeholder');
  });

  it('an agent whose login entries do not exist still runs, with an empty scratch home', async () => {
    const empty = join(root, 'empty-home'); mkdirSync(empty);
    process.env.T3MP3ST_AGENT_HOME = empty;
    rmSync(join(dump, 'claude'), { recursive: true, force: true });
    try { expect((await runLocalAgent('claude', 'hello', { timeoutMs: 10000 })).ok).toBe(true); } finally { process.env.T3MP3ST_AGENT_HOME = realHome; }
    expect(readFileSync(join(dump, 'claude', 'ls'), 'utf8').trim()).toBe('');
  });
});
