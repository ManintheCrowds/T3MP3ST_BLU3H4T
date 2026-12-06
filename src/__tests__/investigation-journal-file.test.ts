import { chmodSync, constants as fsc, mkdirSync, promises as fsp, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { InvestigationBoard } from '../investigation/board.js';
import { BoardAuthority } from '../investigation/principals.js';
import { allowAllGate } from './helpers/board-gates.js';
import { restartStore } from './helpers/journal.js';

const auth = new BoardAuthority();
const op = auth.human('operator-a');
const options = () => ({ missionId: 'mission-1', scope: [] as string[], authority: auth, contentGate: allowAllGate() });

const dirs: string[] = [];
function tempDir(): string {
  const dir = mkdtempSync(path.join(tmpdir(), 'board-file-'));
  dirs.push(dir);
  return dir;
}
afterEach(() => {
  vi.restoreAllMocks();
  while (dirs.length) rmSync(dirs.pop() as string, { recursive: true, force: true });
});

const posix = process.platform !== 'win32';

describe.runIf(posix)('journal file hardening', () => {
  it('every file it creates is created 0600, not created wide and narrowed after (Auditor r2 NIT-9)', async () => {
    const real = fsp.open.bind(fsp);
    const creates: Array<{ file: string; mode: unknown }> = [];
    vi.spyOn(fsp, 'open').mockImplementation(((file: Parameters<typeof fsp.open>[0], flags?: Parameters<typeof fsp.open>[1], mode?: Parameters<typeof fsp.open>[2]) => {
      if (typeof flags === 'number' && (flags & fsc.O_CREAT) !== 0) creates.push({ file: String(file), mode });
      return real(file, flags, mode);
    }) as typeof fsp.open);
    const file = path.join(tempDir(), 'j.jsonl');
    const board = await InvestigationBoard.open(options(), await restartStore(file));
    await board.addHint({ by: op, text: 'x' });
    await board.addHint({ by: op, text: 'y' });
    expect(creates.length).toBeGreaterThanOrEqual(3); // journal, lock, head (temp)
    for (const c of creates) expect(c.mode, c.file).toBe(0o600);
  });

  it('creates the journal with mode 0600', async () => {
    const file = path.join(tempDir(), 'j.jsonl');
    const board = await InvestigationBoard.open(options(), (await restartStore(file)));
    await board.addHint({ by: op, text: 'x' });
    expect(statSync(file).mode & 0o777).toBe(0o600);
  });

  it('tightens an existing group- or world-readable journal it owns', async () => {
    const file = path.join(tempDir(), 'j.jsonl');
    writeFileSync(file, '');
    chmodSync(file, 0o644);
    await (await restartStore(file)).load();
    expect(statSync(file).mode & 0o777).toBe(0o600);
  });

  it('refuses a symlinked journal for load and append, without touching the target', async () => {
    const dir = tempDir();
    const target = path.join(dir, 'elsewhere.txt');
    writeFileSync(target, 'do not touch\n');
    chmodSync(target, 0o644);
    const link = path.join(dir, 'j.jsonl');
    symlinkSync(target, link);
    const store = (await restartStore(link));
    await expect(store.load()).rejects.toThrow(/symlink/);
    await expect(InvestigationBoard.open(options(), store)).rejects.toThrow(/symlink/);
    const event = { v: 1 as const, seq: 1, at: '2026-12-06T12:00:00.000Z', missionId: 'mission-1', type: 'hint_added' as const, nodeId: 'n1', by: { kind: 'human' as const, id: 'operator-a' }, text: 'x' };
    await expect((await restartStore(link)).append([event])).rejects.toThrow(/symlink/);
    expect(statSync(target).mode & 0o777).toBe(0o644);
    expect(readFileSync(target, 'utf8')).toBe('do not touch\n');
  });

  it('refuses a dangling symlink instead of creating its target', async () => {
    const dir = tempDir();
    const link = path.join(dir, 'j.jsonl');
    symlinkSync(path.join(dir, 'created-through-link.jsonl'), link);
    await expect(InvestigationBoard.open(options(), (await restartStore(link)))).rejects.toThrow(/symlink/);
    const event = { v: 1 as const, seq: 1, at: '2026-12-06T12:00:00.000Z', missionId: 'mission-1', type: 'hint_added' as const, nodeId: 'n1', by: { kind: 'human' as const, id: 'operator-a' }, text: 'x' };
    await expect((await restartStore(link)).append([event])).rejects.toThrow(/symlink/);
    expect(() => statSync(path.join(dir, 'created-through-link.jsonl'))).toThrow();
  });

  it('refuses a path that is not a regular file', async () => {
    const dir = tempDir();
    const sub = path.join(dir, 'a-directory');
    mkdirSync(sub);
    await expect((await restartStore(sub)).load()).rejects.toThrow(/regular file|EISDIR/);
  });
});
