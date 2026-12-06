/**
 * Persistence for the investigation board: an append-only journal of
 * board events. JSONL on disk (one event per line) or in memory for tests.
 *
 * Loading validates every line and fails closed on anything malformed,
 * except an unterminated final line, which is what a crash mid-append
 * leaves behind: it is ignored on load and cut before the next append.
 */

import { constants as fsc, promises as fs } from 'node:fs';
import type { FileHandle } from 'node:fs/promises';
import { BOARD_EVENT_TYPES, BOARD_EVENT_VERSION, type BoardEvent } from './events.js';
import { MAX_HINT_LENGTH } from './index.js';
import { PRINCIPAL_ID } from './principals.js';
import { FINDING_REF_FIELD, ID_FIELD, TOOL_FIELD, canonicalIntentTarget } from './fields.js';

const FIELD_GRAMMAR: Record<string, RegExp> = {
  nodeId: ID_FIELD,
  intentId: ID_FIELD,
  assetId: ID_FIELD,
  about: ID_FIELD,
  missionId: ID_FIELD,
  tool: TOOL_FIELD,
  findingRef: FINDING_REF_FIELD,
};

export interface BoardStore {
  /** Appends events in order. Resolves once they are durable enough to replay. */
  append(events: readonly BoardEvent[]): Promise<void>;
  /** Every stored event, in order. */
  load(): Promise<BoardEvent[]>;
  /** Releases any lock or handle the store holds. Optional. */
  close?(): Promise<void>;
}

export class BoardStoreError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'BoardStoreError';
  }
}

/** Upper bound on one journal line, well above the largest legal event. */
export const MAX_JOURNAL_LINE_BYTES = 64 * 1024;

const STRING_FIELDS: Record<BoardEvent['type'], readonly string[]> = {
  goal_added: ['nodeId', 'text'],
  intent_proposed: ['nodeId', 'text', 'target', 'tool'],
  intent_claimed: ['intentId', 'tier'],
  intent_released: ['intentId'],
  intent_expired: ['intentId'],
  intent_concluded: ['intentId'],
  fact_recorded: ['nodeId', 'intentId', 'text'],
  finding_linked: ['nodeId', 'intentId', 'findingRef'],
  hint_added: ['nodeId', 'text'],
  anchor_added: ['nodeId', 'assetId'],
  reason_acquired: [],
  reason_released: [],
  reason_expired: [],
  leases_dropped_on_open: [],
  board_opened_ungated: [],
};

const NO_PRINCIPAL: ReadonlySet<BoardEvent['type']> = new Set(['leases_dropped_on_open', 'board_opened_ungated']);

const isNonEmptyString = (value: unknown): value is string => typeof value === 'string' && value.length > 0;

/** Throws BoardStoreError unless `value` is a well-formed board event. */
export function validateBoardEvent(value: unknown): BoardEvent {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new BoardStoreError('event is not an object');
  }
  const event = value as Record<string, unknown>;
  if (event.v !== BOARD_EVENT_VERSION) throw new BoardStoreError('unsupported event version');
  if (!Number.isSafeInteger(event.seq) || (event.seq as number) < 1) throw new BoardStoreError('bad event seq');
  if (!isNonEmptyString(event.at) || Number.isNaN(Date.parse(event.at))) throw new BoardStoreError('bad event time');
  if (!isNonEmptyString(event.missionId)) throw new BoardStoreError('bad event missionId');
  if (!isNonEmptyString(event.type) || !BOARD_EVENT_TYPES.has(event.type as BoardEvent['type'])) {
    throw new BoardStoreError('unknown event type');
  }
  const type = event.type as BoardEvent['type'];
  for (const field of STRING_FIELDS[type]) {
    if (!isNonEmptyString(event[field])) throw new BoardStoreError(`${type} needs ${field}`);
  }
  if (!NO_PRINCIPAL.has(type)) {
    const by = event.by as Record<string, unknown> | undefined;
    if (
      typeof by !== 'object' ||
      by === null ||
      (by.kind !== 'human' && by.kind !== 'worker') ||
      typeof by.id !== 'string' ||
      !PRINCIPAL_ID.test(by.id) ||
      Object.keys(by).length !== 2
    ) {
      throw new BoardStoreError(`${type} needs a principal`);
    }
  }
  for (const [name, grammar] of Object.entries(FIELD_GRAMMAR)) {
    if (event[name] !== undefined && (typeof event[name] !== 'string' || !grammar.test(event[name] as string))) {
      throw new BoardStoreError(`${type} has a malformed ${name}`);
    }
  }
  if (event.target !== undefined) {
    let canonical: string | undefined;
    try {
      canonical = canonicalIntentTarget(event.target);
    } catch {
      canonical = undefined;
    }
    if (canonical !== event.target) throw new BoardStoreError(`${type} has a malformed target`);
  }
  if (typeof event.text === 'string' && event.text.length > MAX_HINT_LENGTH) {
    throw new BoardStoreError(`${type} text too long`);
  }
  switch (type) {
    case 'intent_proposed': {
      const from = event.from;
      const ok =
        Array.isArray(from) &&
        from.length > 0 &&
        from.every(
          (item) =>
            typeof item === 'object' &&
            item !== null &&
            isNonEmptyString((item as Record<string, unknown>).nodeId) &&
            ID_FIELD.test((item as Record<string, unknown>).nodeId as string) &&
            ['spawns', 'derived_from'].includes((item as Record<string, unknown>).edge as string),
        );
      if (!ok) throw new BoardStoreError('intent_proposed needs from');
      break;
    }
    case 'intent_claimed':
      if (!['low', 'med', 'high'].includes(event.tier as string) || typeof event.humanApproved !== 'boolean') {
        throw new BoardStoreError('intent_claimed needs tier and humanApproved');
      }
      break;
    case 'hint_added':
      if (event.about !== undefined && !isNonEmptyString(event.about)) throw new BoardStoreError('hint_added about must be an id');
      break;
    case 'leases_dropped_on_open':
      if (!Array.isArray(event.intentIds) || !event.intentIds.every((id) => isNonEmptyString(id) && ID_FIELD.test(id))) {
        throw new BoardStoreError('leases_dropped_on_open needs intentIds');
      }
      break;
    default:
      break;
  }
  return structuredClone(event) as unknown as BoardEvent;
}

export class MemoryBoardStore implements BoardStore {
  private readonly events: BoardEvent[] = [];

  async append(events: readonly BoardEvent[]): Promise<void> {
    for (const event of events) this.events.push(structuredClone(validateBoardEvent(event)));
  }

  async load(): Promise<BoardEvent[]> {
    return this.events.map((event) => structuredClone(event));
  }
}

export interface JsonlBoardStoreOptions {
  /** Largest journal file accepted, in bytes. Default 64 MiB. */
  maxBytes?: number;
  /** Most events the journal may hold. Default 100 000. */
  maxEvents?: number;
}

export const DEFAULT_JOURNAL_MAX_BYTES = 64 * 1024 * 1024;
export const DEFAULT_JOURNAL_MAX_EVENTS = 100_000;

export class JsonlBoardStore implements BoardStore {
  readonly maxBytes: number;
  readonly maxEvents: number;
  #eventCount?: number;
  #tailChecked = false;
  #locked = false;
  #closed = false;

  /**
   * `path` must come from operator configuration or code, never from
   * mission input, agent output or a request: the store trusts it as the
   * place to write. Symlinks are refused and the file is kept private.
   */
  constructor(
    readonly path: string,
    options: JsonlBoardStoreOptions = {},
  ) {
    if (!path) throw new BoardStoreError('journal path is required');
    this.maxBytes = options.maxBytes ?? DEFAULT_JOURNAL_MAX_BYTES;
    this.maxEvents = options.maxEvents ?? DEFAULT_JOURNAL_MAX_EVENTS;
    if (!Number.isSafeInteger(this.maxBytes) || this.maxBytes <= 0 || !Number.isSafeInteger(this.maxEvents) || this.maxEvents <= 0) {
      throw new BoardStoreError('journal limits must be positive integers');
    }
  }

  /**
   * Opens the journal without following a symlink, then checks it is a
   * regular file owned by this user. A group- or world-accessible file is
   * tightened to 0600; one owned by someone else is refused.
   */
  async #open(flags: number): Promise<FileHandle> {
    let handle: FileHandle;
    try {
      handle = await fs.open(this.path, flags | (fsc.O_NOFOLLOW ?? 0), 0o600);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === 'ELOOP' || code === 'EMLINK') throw new BoardStoreError('journal path is a symlink');
      throw err;
    }
    try {
      const stat = await handle.stat();
      if (!stat.isFile()) throw new BoardStoreError('journal path is not a regular file');
      const uid = process.getuid?.();
      if (uid !== undefined && stat.uid !== uid) throw new BoardStoreError('journal file is owned by another user');
      if ((stat.mode & 0o077) !== 0) await handle.chmod(0o600);
      return handle;
    } catch (err) {
      await handle.close();
      throw err;
    }
  }

  get lockPath(): string {
    return `${this.path}.lock`;
  }

  /**
   * Takes the single-writer lock: `<path>.lock`, created with O_EXCL and
   * holding this process id. A lock left by a process that no longer
   * exists (process.kill(pid, 0) reports ESRCH) is removed and retaken
   * once. A live holder, including another store in this process, or an
   * unreadable lock file, is refused.
   */
  async #lock(): Promise<void> {
    if (this.#closed) throw new BoardStoreError('journal store is closed');
    if (this.#locked) return;
    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        const handle = await fs.open(this.lockPath, fsc.O_WRONLY | fsc.O_CREAT | fsc.O_EXCL | (fsc.O_NOFOLLOW ?? 0), 0o600);
        try {
          await handle.writeFile(`${process.pid}\n`, 'utf8');
          await handle.sync();
        } finally {
          await handle.close();
        }
        this.#locked = true;
        return;
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== 'EEXIST' || attempt > 0) {
          if ((err as NodeJS.ErrnoException).code === 'EEXIST') throw new BoardStoreError('journal is locked by another writer');
          throw err;
        }
        if (!(await this.#lockIsStale())) throw new BoardStoreError('journal is locked by another writer');
        await fs.unlink(this.lockPath);
      }
    }
  }

  async #lockIsStale(): Promise<boolean> {
    let text: string;
    try {
      const handle = await fs.open(this.lockPath, fsc.O_RDONLY | (fsc.O_NOFOLLOW ?? 0));
      try {
        text = await handle.readFile('utf8');
      } finally {
        await handle.close();
      }
    } catch {
      return false;
    }
    const match = /^(\d{1,10})\n?$/.exec(text);
    if (!match) return false;
    const pid = Number(match[1]);
    if (pid === process.pid || pid <= 0) return false;
    try {
      process.kill(pid, 0);
      return false;
    } catch (err) {
      return (err as NodeJS.ErrnoException).code === 'ESRCH';
    }
  }

  /** Releases the writer lock. The store cannot be used afterwards. */
  async close(): Promise<void> {
    if (this.#closed) return;
    this.#closed = true;
    if (!this.#locked) return;
    this.#locked = false;
    await fs.unlink(this.lockPath).catch(() => undefined);
  }

  async append(events: readonly BoardEvent[]): Promise<void> {
    if (events.length === 0) return;
    await this.#lock();
    const lines = events.map((event) => {
      const line = JSON.stringify(validateBoardEvent(event));
      if (Buffer.byteLength(line) > MAX_JOURNAL_LINE_BYTES) throw new BoardStoreError('event too large for the journal');
      return `${line}\n`;
    });
    if (!this.#tailChecked) {
      await this.#repairTail();
      this.#tailChecked = true;
    }
    if (this.#eventCount === undefined) this.#eventCount = (await this.load()).length;
    if (this.#eventCount + lines.length > this.maxEvents) throw new BoardStoreError('journal event limit reached');
    const payload = lines.join('');
    const handle = await this.#open(fsc.O_WRONLY | fsc.O_APPEND | fsc.O_CREAT);
    try {
      const { size } = await handle.stat();
      if (size + Buffer.byteLength(payload) > this.maxBytes) throw new BoardStoreError('journal size limit reached');
      await handle.appendFile(payload, 'utf8');
      await handle.sync();
      this.#eventCount += lines.length;
    } finally {
      await handle.close();
    }
  }

  /**
   * A crash mid-append can leave a last line with no newline. It was never
   * acknowledged, and appending after it would weld the next event onto it
   * and corrupt both. Before the first append, cut the file back to its
   * last newline.
   */
  async #repairTail(): Promise<void> {
    let handle;
    try {
      handle = await this.#open(fsc.O_RDWR);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') return;
      throw err;
    }
    try {
      const { size } = await handle.stat();
      if (size === 0) return;
      const window = Math.min(size, MAX_JOURNAL_LINE_BYTES + 1);
      const buffer = Buffer.alloc(window);
      await handle.read(buffer, 0, window, size - window);
      if (buffer[window - 1] === 0x0a) return;
      const lastNewline = buffer.lastIndexOf(0x0a);
      if (lastNewline === -1 && window < size) throw new BoardStoreError('journal tail is too large to repair');
      await handle.truncate(lastNewline === -1 ? 0 : size - window + lastNewline + 1);
      await handle.sync();
    } finally {
      await handle.close();
    }
  }

  async load(): Promise<BoardEvent[]> {
    await this.#lock();
    let handle: FileHandle;
    try {
      handle = await this.#open(fsc.O_RDONLY);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') return [];
      throw err;
    }
    let raw: string;
    try {
      const { size } = await handle.stat();
      if (size > this.maxBytes) throw new BoardStoreError('journal is larger than its size limit');
      raw = await handle.readFile('utf8');
    } finally {
      await handle.close();
    }
    const lines = raw.split('\n');
    // Whatever follows the last newline was never acknowledged (a crash
    // mid-append). It is ignored here and cut before the next append.
    lines.pop();
    const events: BoardEvent[] = [];
    lines.forEach((line, index) => {
      if (line.trim() === '') return;
      if (events.length >= this.maxEvents) throw new BoardStoreError('journal holds more events than its limit');
      events.push(parseLine(line, index + 1));
    });
    this.#eventCount = events.length;
    return events;
  }
}

function parseLine(line: string, lineNumber: number): BoardEvent {
  if (Buffer.byteLength(line) > MAX_JOURNAL_LINE_BYTES) {
    throw new BoardStoreError(`journal line ${lineNumber} is too large`);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(line);
  } catch {
    throw new BoardStoreError(`journal line ${lineNumber} is not JSON`);
  }
  try {
    return validateBoardEvent(parsed);
  } catch (err) {
    throw new BoardStoreError(`journal line ${lineNumber}: ${(err as Error).message}`);
  }
}
