# Investigation Board

The investigation board turns a mission's investigation graph into a shared,
governed blackboard. Defensive workers coordinate only through what is on the
board, which is the "stigmergic coordination for defenders" idea in
[VISION.md](../../VISION.md) (Vector 2) made concrete: a worker deposits a fact,
the next reasoning pass reads it and proposes new intents, and other workers
claim those intents.

Code: `src/investigation/` (`board.ts`, `principals.ts`, `fields.ts`,
`lease.ts`, `claim-gate.ts`, `content-gate.ts`, `gate-call.ts`, `limits.ts`,
`events.ts`, `store.ts`, `export.ts`).

## Who can do what

Callers act through `Principal` handles minted by the board's
`BoardAuthority` (`authority.human(id)`, `authority.worker(id)`). The board
accepts only handles from its own authority; a copied `{ kind, id }` object is
refused. Keep the authority with operator-facing code.

| Node | Who writes it | Origin | Taint |
|---|---|---|---|
| goal | human principal | `operator_human` | trusted (tainted on an ungated board) |
| intent | holder of the mission's reason lock | `operator_human` or `llm_worker` | tainted unless human and every source is trusted |
| fact | worker holding a live claim on the intent | `tool` | always tainted |
| finding | any principal | from the principal | tainted unless human and the intent is trusted |
| hint | human principal, any time | `operator_human` | trusted (tainted on an ungated board) |

Origin and taint are set by the board from the principal and the node kind.
They are never read from input or from the journal.

## Controls

- **Strict targets and scope.** Intent targets are parsed by
  `governance/scope-match.ts` into a host, IP or CIDR (no URLs, userinfo,
  whitespace or shell metacharacters) and only the canonical form is stored.
  An intent outside the mission scope is refused when proposed, checked again
  when claimed and again when the journal is replayed.
- **Closed field grammars.** Ids, tool names, finding refs and archetypes have
  fixed grammars and length caps (`fields.ts`). Errors carry a code and a
  fixed message; rejected values are never echoed.
- **Risk tier and HITL at claim.** The tool goes through the existing
  `RiskTierGate` (own-key lookup; unknown tools are high tier). A high-tier
  claim needs `HITLGateManager.requestApproval` to return exactly `true`. No
  HITL gate, a denial, an error, or no answer within `approvalTimeoutMs`
  (default 15 minutes; the prompt is then withdrawn) refuses the claim. One
  prompt per intent at a time; racing claimants are refused, not re-prompted.
  The prompt text is built from quoted, capped structured fields only.
- **Leases on a monotonic clock.** A claim is a lease with a heartbeat. A
  stale claim is reaped back to open and its old holder gets `expired`. Only
  the holder can record facts on, release or conclude the intent. A clock that
  steps back cannot revive a lease; a non-finite reading is refused.
- **One reason lock per mission.** Only its holder may propose intents.
- **Structural checks before the gate.** Principal kind, reason lock, claim
  holder and source nodes are checked before any text is sent to the gate, and
  again under the board lock afterwards.
- **Limits.** Node count, total text bytes and writes per principal per window
  are capped (`limits.ts`, `limit_reached`). Reads are budgeted, with slots
  reserved for trusted nodes; `omittedNodes` reports what was left out.
- **Approval does not block the board.** Human approval and gate calls run
  outside the board's critical section; a pending approval never blocks hints.
- **No side door.** Board internals are `#private`; the raw
  `InvestigationGraph` is not exported from the package root. `events()`
  returns metadata only (type, sequence, ids, principal, text length).
  `read()` has no side effects.

## The content gate contract

Every board write and read passes through one `BoardContentGate`. It is a
required board option: there is no default. `UNSAFE_NO_CONTENT_GATE` is an
explicit opt-out for tests; a board using it stamps `contentGate: 'none'` on
every view and export, journals `board_opened_ungated`, and marks every node
tainted.

> **S7 — SCP content gate.** This contract is now backed by `ScpBoardGate`
> (`src/investigation/scp-gate.ts`). See [board-scp-gate.md](board-scp-gate.md)
> for the verdict table, the prompt envelope, timing bounds and owned
> exceptions.

```ts
interface BoardContentGate {
  readonly policyVersion?: string; // optional: enables the read-verdict cache
  inspectWrite(write: BoardWrite): Promise<BoardWriteVerdict>; // sink 'state'
  inspectRead(read: BoardRead): Promise<BoardReadVerdict>;     // sink 'llm_context'
}
```

What the board guarantees, and what a gate must assume:

- **Closed verdict set.** A write verdict must be exactly
  `{ action: 'allow', text }` or `{ action: 'reject', reason }`; a read
  verdict exactly `{ action: 'allow', view }` or `{ action: 'reject', reason }`.
  Anything else is malformed.
- **Fail closed.** A gate that throws, misses its deadline
  (`contentGateTimeoutMs`, default 2 s) or returns a malformed verdict fails
  the call with `content_gate_failed` and a fixed message. Nothing is stored or
  returned. There is no fail-open path.
- **Fixed point on write.** If an allow changes the text, the board runs
  `inspectWrite` again on the new text, up to `contentGateMaxRounds` (default
  3), and stores only text the gate allows unchanged.
- **Read views are checked.** An allowed view may only drop nodes, edges,
  anchors, intents or the reason lock, and shorten node labels. Added ids,
  changed fields (kind, origin, taint, target, status, ...), unknown keys or
  longer text fail with `content_gate_failed`. The returned view is rebuilt
  from the board's snapshot and deep-frozen.
- **Re-gate on load.** On `open()`, journal text is re-run through
  `inspectWrite` with `source: 'replay'`. It must come back allowed and
  unchanged, or the record is quarantined.
- **Read-only context.** `BoardWrite.fields` (intent target and tool) is a
  frozen copy given for context. A gate cannot change it; only `text` is
  screened. `principal` and `origin` are set by the board.

### Wiring SCP

The SCP-backed gate belongs to the follow-up PR. It should run on the Python
SCP (or a TypeScript port with a parity test suite against it). Do not wire
the current TypeScript `SCPClient.runPipeline` directly: it fails open on error
and has no containment step, which breaks the contract above. If an inline,
reduced engine is ever used, it must be an explicit, flagged degraded mode that
refuses `llm_context` reads. The per-render nonce envelope for prompts is also
part of that PR.

## Persistence and export

- `InvestigationBoard.open(options, new JsonlBoardStore(path, { key }))`
  replays the journal before accepting writes. `path` is operator
  configuration, never mission input or agent output.
- Each line is `{"e": event, "mac": hex}`: HMAC-SHA256 chained over the
  previous line's MAC. The key comes from `options.key` or
  `T3MP3ST_BOARD_JOURNAL_KEY` (at least 32 bytes); without one the store
  refuses to start. Keep the key out of the repository and away from the
  journal.
- Replay quarantines records it cannot verify, records the gate now rejects or
  would change, records whose authority no longer holds (human-only nodes,
  scope, reason lock, claim holder) and records that depend on any of these.
  `tier` and `humanApproved` are never read back. `board.quarantined()` lists
  `{ seq, type, reason }` without text.
- The journal is opened with `O_NOFOLLOW`, must be a regular file owned by the
  current user, and is kept at mode 0600. A single-writer lock file
  (`<path>.lock`, holding the pid) keeps out a second writer; a lock left by a
  dead process is taken over. `board.close()` releases it.
- A crash-partial last line is ignored on load and cut before the next append.
  File size and event count are capped.
- If a journal write fails, the board refuses all later writes.
- Claims and the reason lock do not survive a restart.
- `board.export(reader, 'json' | 'mermaid')` goes through `read()`. JSON uses
  format `t3mp3st.investigation-board/v2` with `untrusted: true`, a fixed
  notice, `contentGate` and origin and taint on every node. Mermaid carries
  structure only, from fixed lists of kinds and statuses.

## Not in this change


- Worker pool, per-task timeouts and a salvage pass for timed-out work
  (follow-up PR).
- Token budgets, a noise governor and multi-provider worker rotation.
- A War Room view of the board. Exports are the read path for now.
- Hard-stop cancellation of in-flight workers.
