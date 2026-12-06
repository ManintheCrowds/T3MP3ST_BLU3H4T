/**
 * Persistence for the investigation board: an append-only journal of
 * board events. JSONL on disk (one event per line) or in memory for tests.
 *
 * Loading validates every line and fails closed on anything malformed,
 * except an unterminated final line, which is what a crash mid-append
 * leaves behind: it is ignored on load and cut before the next append.
 */

import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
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

/** One stored event and whether the store could prove it wrote it. */
export interface JournalRecord {
  event: BoardEvent;
  /**
   * True only when the store vouches for the record (a valid MAC chain link
   * for JsonlBoardStore; always for MemoryBoardStore). The board
   * quarantines unverified records on replay.
   */
  verified: boolean;
}

export interface BoardStore {
  /** Appends events in order. Resolves once they are durable enough to replay. */
  append(events: readonly BoardEvent[]): Promise<void>;
  /** Every stored record, in order. */
  load(): Promise<JournalRecord[]>;
  /** Releases any lock or handle the store holds. Optional. */
  close?(): Promise<void>;
  /** Most events this store will hold. Optional: the board never writes past it, so a full store is a refusal, not a latch. */
  readonly maxEvents?: number;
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
  intent_finished: ['intentId'],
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

  /** In-process memory: every record is one this store wrote, so all are verified. */
  async load(): Promise<JournalRecord[]> {
    return this.events.map((event) => ({ event: structuredClone(event), verified: true }));
  }
}

/** Env var holding the journal MAC key when none is passed in options. */
export const JOURNAL_KEY_ENV = 'T3MP3ST_BOARD_JOURNAL_KEY';
const MIN_KEY_BYTES = 32;
/** Room for the {"e":…,"mac":"…"} wrapper around one event. */
const SEAL_OVERHEAD_BYTES = 128;
/** Lock file text: "<pid>" (older form) or "<pid> <32 hex nonce>", then a newline. */
const LOCK_TEXT = /^(\d{1,10})(?: ([0-9a-f]{32}))?\n?$/;

/** True only when `pid` can be shown not to exist. This process, and any pid we may not signal, count as alive. */
async function processIsGone(pid: number): Promise<boolean> {
  if (pid <= 0 || pid === process.pid) return false;
  try {
    process.kill(pid, 0);
    return false;
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === 'ESRCH';
  }
}

/**
 * The MAC for one journal line: HMAC-SHA256 over the previous line's stored
 * MAC and this line's event JSON. Chaining on the stored MAC means an edited
 * or inserted line fails, and so does the line after a deleted one.
 */
export function journalMac(key: Buffer, prevMac: string, eventJson: string): string {
  return createHmac('sha256', key).update(prevMac).update('\n').update(eventJson).digest('hex');
}

/** One sealed journal line (no newline). */
export function sealJournalLine(key: Buffer, prevMac: string, event: BoardEvent): { line: string; mac: string } {
  const eventJson = JSON.stringify(event);
  const mac = journalMac(key, prevMac, eventJson);
  return { line: `{"e":${eventJson},"mac":"${mac}"}`, mac };
}

/**
 * The seal on the journal head: HMAC-SHA256 over the record count and the
 * last record's chain MAC. The chain MAC already commits to every record
 * before it, so one small sealed value pins the journal's length and content.
 */
export function headSeal(key: Buffer, count: number, lastMac: string): string {
  return createHmac('sha256', key).update('head\n').update(String(count)).update('\n').update(lastMac).digest('hex');
}

/**
 * A fresh random journal MAC key (32 bytes). The store only checks a key's
 * length, because it cannot tell a random key from a chosen one; use this to
 * make one, store it outside the repository, and pass it as options.key or
 * in T3MP3ST_BOARD_JOURNAL_KEY.
 */
export function generateJournalKey(): Buffer {
  return randomBytes(MIN_KEY_BYTES);
}

function resolveKey(key: string | Buffer | undefined): Buffer {
  const raw = key ?? process.env[JOURNAL_KEY_ENV];
  const bytes = typeof raw === 'string' ? Buffer.from(raw, 'utf8') : raw;
  if (!bytes || bytes.length < MIN_KEY_BYTES) {
    throw new BoardStoreError(`a journal MAC key of at least ${MIN_KEY_BYTES} bytes is required (options.key or ${JOURNAL_KEY_ENV})`);
  }
  return Buffer.from(bytes);
}

export interface JsonlBoardStoreOptions {
  /**
   * HMAC key for the journal chain, at least 32 bytes. Defaults to the
   * T3MP3ST_BOARD_JOURNAL_KEY env var. Keep it out of the repo and out of
   * the journal's directory. Without a key the store refuses to start.
   */
  key?: string | Buffer;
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
  readonly #key: Buffer;
  #lastMac?: string;
  #eventCount?: number;
  #tailChecked = false;
  #locked = false;
  #closed = false;
  readonly #nonce = randomBytes(16).toString('hex');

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
    this.#key = resolveKey(options.key);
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
   * Takes the single-writer lock: `<path>.lock`, holding this process id and
   * a per-store random nonce. The lock only ever appears complete (it is
   * written to a private temp file, then link()ed into place, which fails
   * with EEXIST if a lock exists), so there is no half-written lock to
   * misread. A live holder, including another store in this process, or an
   * unreadable lock file, is refused.
   *
   * A lock whose process no longer exists (process.kill(pid, 0) reports
   * ESRCH) is taken over under a second, short-lived `.takeover` lock:
   * only its holder may move the stale lock aside, and it re-reads the lock
   * once it holds the guard. Without that, two starters can both judge the
   * same stale lock dead, one replaces it, and the other then removes the
   * fresh lock and both believe they hold it.
   */
  async #lock(): Promise<void> {
    if (this.#closed) throw new BoardStoreError('journal store is closed');
    if (this.#locked) return;
    if (await this.#linkLock(this.lockPath)) {
      this.#locked = true;
      return;
    }
    const held = await this.#readLockFile(this.lockPath);
    if (!held && !(await fs.lstat(this.lockPath).then(() => true, () => false))) {
      // The holder released between our attempt and our read: one more try.
      if (await this.#linkLock(this.lockPath)) {
        this.#locked = true;
        return;
      }
    }
    if (!held || !(await processIsGone(held.pid)) || !(await this.#takeOverStale(held))) {
      throw new BoardStoreError('journal is locked by another writer');
    }
    this.#locked = true;
  }

  /** Writes `<target>.<pid>.<random>.tmp` holding "<pid> <nonce>", fsynced. Returns its path. */
  async #writeLockTemp(target: string): Promise<string> {
    const tmp = `${target}.${process.pid}.${randomBytes(6).toString('hex')}.tmp`;
    const handle = await fs.open(tmp, fsc.O_WRONLY | fsc.O_CREAT | fsc.O_EXCL | (fsc.O_NOFOLLOW ?? 0), 0o600);
    try {
      await handle.writeFile(`${process.pid} ${this.#nonce}\n`, 'utf8');
      await handle.sync();
    } finally {
      await handle.close();
    }
    return tmp;
  }

  /** Atomically creates `target` holding our pid and nonce. False when it already exists. */
  async #linkLock(target: string): Promise<boolean> {
    const tmp = await this.#writeLockTemp(target);
    try {
      await fs.link(tmp, target);
      return true;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'EEXIST') return false;
      throw err;
    } finally {
      await fs.unlink(tmp).catch(() => undefined);
    }
  }

  async #readLockFile(file: string): Promise<{ text: string; pid: number; nonce?: string } | undefined> {
    let text: string;
    try {
      const handle = await fs.open(file, fsc.O_RDONLY | (fsc.O_NOFOLLOW ?? 0));
      try {
        text = await handle.readFile('utf8');
      } finally {
        await handle.close();
      }
    } catch {
      return undefined;
    }
    const match = LOCK_TEXT.exec(text);
    if (!match) return undefined;
    return { text, pid: Number(match[1]), nonce: match[2] };
  }

  /**
   * Moves a lock file whose content is still `expected` out of the way.
   * Renames first, then checks what was moved; if it is not what was judged
   * stale it is put back and the move reports failure.
   */
  async #removeIfSame(file: string, expected: string): Promise<boolean> {
    const aside = `${file}.gone.${process.pid}.${randomBytes(6).toString('hex')}`;
    try {
      await fs.rename(file, aside);
    } catch {
      return false;
    }
    const moved = await this.#readLockFile(aside);
    if (moved?.text === expected) {
      await fs.unlink(aside).catch(() => undefined);
      return true;
    }
    await fs.link(aside, file).catch(() => undefined);
    await fs.unlink(aside).catch(() => undefined);
    return false;
  }

  async #takeOverStale(stale: { text: string; pid: number }): Promise<boolean> {
    const guard = `${this.lockPath}.takeover`;
    if (!(await this.#linkLock(guard))) {
      // Another starter is taking over, or a starter died holding the guard.
      const other = await this.#readLockFile(guard);
      if (!other || !(await processIsGone(other.pid))) return false;
      if (!(await this.#removeIfSame(guard, other.text)) || !(await this.#linkLock(guard))) return false;
    }
    try {
      const current = await this.#readLockFile(this.lockPath);
      if (current) {
        // Still the lock we judged, still dead: nobody can have replaced it without the guard.
        if (current.text !== stale.text || !(await processIsGone(current.pid))) return false;
        if (!(await this.#removeIfSame(this.lockPath, stale.text))) return false;
      } else if (await fs.lstat(this.lockPath).then(() => true, () => false)) {
        return false; // present but unreadable: not ours to remove
      }
      return await this.#linkLock(this.lockPath);
    } finally {
      const mine = await this.#readLockFile(guard);
      if (mine?.nonce === this.#nonce) await fs.unlink(guard).catch(() => undefined);
    }
  }

  /** Fails closed if the lock file no longer carries this store's nonce (it was removed or replaced). */
  async #verifyLock(): Promise<void> {
    const held = await this.#readLockFile(this.lockPath);
    if (held?.nonce !== this.#nonce || held.pid !== process.pid) {
      this.#locked = false;
      throw new BoardStoreError('journal writer lock was lost');
    }
  }

  get headPath(): string {
    return `${this.path}.head`;
  }

  /**
   * Records the journal's length and last chain MAC, sealed with the key, in
   * `<path>.head` (private temp file, fsync, rename). Written after every
   * successful append, so the head is never ahead of the journal except when
   * someone cut the journal.
   */
  async #writeHead(count: number, lastMac: string): Promise<void> {
    const body = `${JSON.stringify({ count, mac: lastMac, seal: headSeal(this.#key, count, lastMac) })}\n`;
    const tmp = `${this.headPath}.${process.pid}.${randomBytes(6).toString('hex')}.tmp`;
    const handle = await fs.open(tmp, fsc.O_WRONLY | fsc.O_CREAT | fsc.O_EXCL | (fsc.O_NOFOLLOW ?? 0), 0o600);
    try {
      await handle.writeFile(body, 'utf8');
      await handle.sync();
    } finally {
      await handle.close();
    }
    try {
      await fs.rename(tmp, this.headPath);
    } catch (err) {
      await fs.unlink(tmp).catch(() => undefined);
      throw err;
    }
  }

  /**
   * Compares the loaded journal with its sealed head. A journal that holds
   * fewer records than the head recorded, or whose record at that position
   * has a different MAC, was cut or swapped: refuse it. A head that does not
   * verify (a wrong key, or an edited head) is refused too. A journal longer
   * than its head is fine (a crash between the append and the head write).
   * No head file at all is accepted, and written, only when every record
   * verified.
   */
  async #checkHead(macs: readonly string[], allVerified: boolean): Promise<void> {
    let text: string | undefined;
    try {
      const handle = await fs.open(this.headPath, fsc.O_RDONLY | (fsc.O_NOFOLLOW ?? 0));
      try {
        text = await handle.readFile('utf8');
      } finally {
        await handle.close();
      }
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === 'ELOOP' || code === 'EMLINK') throw new BoardStoreError('journal head is a symlink');
      if (code !== 'ENOENT') throw err;
    }
    if (text === undefined) {
      if (macs.length > 0 && allVerified) await this.#writeHead(macs.length, macs[macs.length - 1] as string);
      return;
    }
    let head: { count: number; mac: string; seal: string } | undefined;
    try {
      const parsed = JSON.parse(text) as Record<string, unknown>;
      if (
        Number.isSafeInteger(parsed.count) &&
        (parsed.count as number) > 0 &&
        typeof parsed.mac === 'string' &&
        typeof parsed.seal === 'string' &&
        Object.keys(parsed).length === 3
      ) {
        head = parsed as { count: number; mac: string; seal: string };
      }
    } catch {
      head = undefined;
    }
    const expected = head ? headSeal(this.#key, head.count, head.mac) : '';
    if (!head || head.seal.length !== expected.length || !timingSafeEqual(Buffer.from(head.seal), Buffer.from(expected))) {
      throw new BoardStoreError('journal head does not verify (wrong key, or the head was edited)');
    }
    if (macs.length < head.count) throw new BoardStoreError('journal is shorter than its sealed head: records were cut off the end');
    if (macs[head.count - 1] !== head.mac) throw new BoardStoreError('journal does not match its sealed head');
  }

  /** Releases the writer lock, only if it is still ours. The store cannot be used afterwards. */
  async close(): Promise<void> {
    if (this.#closed) return;
    this.#closed = true;
    if (!this.#locked) return;
    this.#locked = false;
    const held = await this.#readLockFile(this.lockPath);
    if (held?.nonce === this.#nonce) await fs.unlink(this.lockPath).catch(() => undefined);
  }

  async append(events: readonly BoardEvent[]): Promise<void> {
    if (events.length === 0) return;
    await this.#lock();
    await this.#verifyLock();
    for (const event of events) {
      if (Buffer.byteLength(JSON.stringify(validateBoardEvent(event))) > MAX_JOURNAL_LINE_BYTES) throw new BoardStoreError('event too large for the journal');
    }
    if (!this.#tailChecked) {
      await this.#repairTail();
      this.#tailChecked = true;
    }
    if (this.#eventCount === undefined || this.#lastMac === undefined) await this.load();
    const count = this.#eventCount ?? 0;
    if (count + events.length > this.maxEvents) throw new BoardStoreError('journal event limit reached');
    let prev = this.#lastMac ?? '';
    const lines = events.map((event) => {
      const sealed = sealJournalLine(this.#key, prev, event);
      prev = sealed.mac;
      return `${sealed.line}\n`;
    });
    const payload = lines.join('');
    const handle = await this.#open(fsc.O_WRONLY | fsc.O_APPEND | fsc.O_CREAT);
    try {
      const { size } = await handle.stat();
      if (size + Buffer.byteLength(payload) > this.maxBytes) throw new BoardStoreError('journal size limit reached');
      await handle.appendFile(payload, 'utf8');
      await handle.sync();
      this.#eventCount = count + events.length;
      this.#lastMac = prev;
    } finally {
      await handle.close();
    }
    await this.#writeHead(count + events.length, prev);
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

  async load(): Promise<JournalRecord[]> {
    await this.#lock();
    let handle: FileHandle;
    try {
      handle = await this.#open(fsc.O_RDONLY);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
        this.#eventCount = 0;
        this.#lastMac = '';
        return [];
      }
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
    const records: JournalRecord[] = [];
    const macs: string[] = [];
    let prev = '';
    lines.forEach((line, index) => {
      if (line.trim() === '') return;
      if (records.length >= this.maxEvents) throw new BoardStoreError('journal holds more events than its limit');
      const { event, eventJson, mac } = parseLine(line, index + 1);
      const expected = journalMac(this.#key, prev, eventJson);
      const verified = mac !== undefined && mac.length === expected.length && timingSafeEqual(Buffer.from(mac), Buffer.from(expected));
      records.push({ event, verified });
      macs.push(mac ?? '');
      // Chain on what is stored, so one bad line does not condemn every later one.
      prev = mac ?? '';
    });
    await this.#checkHead(macs, records.every((record) => record.verified));
    this.#eventCount = records.length;
    this.#lastMac = prev;
    return records;
  }
}

/**
 * Parses one journal line. A sealed line is {"e": event, "mac": hex}; any
 * other JSON object is read as a bare event with no MAC (unverified).
 * Unparseable or invalid events fail closed.
 */
function parseLine(line: string, lineNumber: number): { event: BoardEvent; eventJson: string; mac?: string } {
  if (Buffer.byteLength(line) > MAX_JOURNAL_LINE_BYTES + SEAL_OVERHEAD_BYTES) {
    throw new BoardStoreError(`journal line ${lineNumber} is too large`);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(line);
  } catch {
    throw new BoardStoreError(`journal line ${lineNumber} is not JSON`);
  }
  let body: unknown = parsed;
  let mac: string | undefined;
  if (parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed) && Object.keys(parsed).length === 2 && 'e' in parsed && 'mac' in parsed) {
    const sealed = parsed as { e: unknown; mac: unknown };
    body = sealed.e;
    if (typeof sealed.mac === 'string' && /^[0-9a-f]{64}$/.test(sealed.mac)) mac = sealed.mac;
  }
  let event: BoardEvent;
  try {
    event = validateBoardEvent(body);
  } catch (err) {
    throw new BoardStoreError(`journal line ${lineNumber}: ${(err as Error).message}`);
  }
  return { event, eventJson: JSON.stringify(body), mac };
}
