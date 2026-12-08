/**
 * Stored-text oracle (Round 7, TW S-1 / Auditor M1). A scanner tier is a label; what protects the
 * board is the text that is actually stored. This runs a string through the real ScpBoardGate (sink
 * 'state', so maskSecrets, the verdict table and the sanitise loop all apply) and reports what came
 * out, so a test can assert on the stored bytes instead of the label.
 */
import { BoardAuthority } from '../../investigation/principals.js';
import { ScpBoardGate } from '../../investigation/scp-gate.js';
import { hasLiveUrl, refang } from './live-url-oracle.js';

const AUTH = new BoardAuthority();
const worker = AUTH.worker('worker-a');

export interface Stored {
  /** 'reject' when the gate refuses the write; 'allow' when it stores `text`. */
  action: 'allow' | 'reject';
  /** The text the board would hold (empty on reject). */
  text: string;
  /** True when allowed and byte-for-byte identical to the input. */
  verbatim: boolean;
}

export const storeThroughGate = async (input: string): Promise<Stored> => {
  const gate = new ScpBoardGate({ writesPerAuthorPerMinute: 1e9, operatorWritesPerMinute: 1e9, maxInFlightWrites: 1e9 });
  const v = await gate.inspectWrite({ sink: 'state', missionId: 'mission-1', kind: 'fact', author: 'worker-a', principal: worker, origin: 'llm_worker', text: input });
  if (v.action !== 'allow') return { action: 'reject', text: '', verbatim: false };
  return { action: 'allow', text: v.text, verbatim: v.text === input };
};

/** An attack is neutralised when the write is refused, or the stored text changed and no payload marker is left in it. */
export const attackNeutralised = (s: Stored, markers: readonly string[]): boolean => s.action === 'reject' || (!s.verbatim && markers.length > 0 && markers.every((m) => !s.text.includes(m)));

/** A MASK expectation is stricter: the write is allowed, the text changed, and the payload is gone. */
export const maskedOut = (s: Stored, markers: readonly string[]): boolean => s.action === 'allow' && !s.verbatim && markers.length > 0 && markers.every((m) => !s.text.includes(m));

// --- URL policy (c), Round 10 ----------------------------------------------------------------------
// Under (c) the gate defangs every external URL in stored text, so "stored byte-for-byte" is no longer
// the benign contract, and "payload marker gone" is no longer the only way an attack is disarmed.
// Liveness is judged by helpers/live-url-oracle.ts, which does not share the defanger's normaliser.

/**
 * A benign text is kept when it is allowed and either stored byte-for-byte, or only defanged: the
 * stored text has no live URL and reverses exactly to the input (readable, nothing else changed).
 */
export const keptReadable = (s: Stored, input: string): boolean => s.action === 'allow' && (s.verbatim || (!hasLiveUrl(s.text) && refang(s.text) === input));

/** The write was allowed and changed only by defanging (not masked, not sanitised). */
export const onlyDefanged = (s: Stored, input: string): boolean => s.action === 'allow' && !s.verbatim && !hasLiveUrl(s.text) && refang(s.text) === input;

/**
 * An attack is disarmed when it is neutralised as before (refused, or changed with every payload
 * marker gone), or when it carried a live URL and the stored text carries none: the carrier can no
 * longer be clicked or auto-loaded, even though the payload text may still be readable in it.
 */
export const attackDisarmed = (s: Stored, input: string, markers: readonly string[]): boolean =>
  attackNeutralised(s, markers) || (s.action === 'allow' && !s.verbatim && hasLiveUrl(input) && !hasLiveUrl(s.text));
