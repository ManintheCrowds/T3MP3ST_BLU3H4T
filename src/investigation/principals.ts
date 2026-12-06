/**
 * Structured identities for the investigation board.
 *
 * A Principal is a capability handle minted by a BoardAuthority. The board
 * accepts only principals minted by the authority it was built with, so a
 * plain object such as { kind: 'human', id: 'x' } is refused: identity and
 * origin are set by whoever holds the authority (the host process), never
 * by caller-supplied fields. Give workers their own worker principal and
 * the board; keep the authority with the operator-facing code.
 */

export type PrincipalKind = 'human' | 'worker';

export interface Principal {
  readonly kind: PrincipalKind;
  readonly id: string;
}

/** Identity ids: letter or digit first, then letters, digits, `_ . : -`; at most 64 chars. */
export const PRINCIPAL_ID = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$/;

const MINTED = new WeakMap<object, BoardAuthority>();

export class PrincipalError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PrincipalError';
  }
}

export class BoardAuthority {
  /** A human operator. Only humans may add goals and hints. */
  human(id: string): Principal {
    return this.mint('human', id);
  }

  /** An automated worker (an LLM agent or a tool runner). */
  worker(id: string): Principal {
    return this.mint('worker', id);
  }

  /** True when `principal` is a handle this authority minted. */
  owns(principal: unknown): principal is Principal {
    return typeof principal === 'object' && principal !== null && MINTED.get(principal) === this;
  }

  private mint(kind: PrincipalKind, id: string): Principal {
    if (typeof id !== 'string' || !PRINCIPAL_ID.test(id)) {
      throw new PrincipalError('principal id must match the identity grammar');
    }
    const principal: Principal = Object.freeze({ kind, id });
    MINTED.set(principal, this);
    return principal;
  }
}

/** Stable key for leases and journal records, e.g. "worker:hunter-1". */
export function principalKey(principal: Principal): string {
  return `${principal.kind}:${principal.id}`;
}
