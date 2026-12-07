/**
 * Stored-text oracle (Round 7, TW S-1 / Auditor M1). A scanner tier is a label; what protects the
 * board is the text that is actually stored. This runs a string through the real ScpBoardGate (sink
 * 'state', so maskSecrets, the verdict table and the sanitise loop all apply) and reports what came
 * out, so a test can assert on the stored bytes instead of the label.
 */
import { BoardAuthority } from '../../investigation/principals.js';
import { ScpBoardGate } from '../../investigation/scp-gate.js';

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
