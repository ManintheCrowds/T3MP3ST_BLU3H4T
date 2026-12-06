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
| finding | a human principal, or the worker that last held a claim on the intent (anchors too) | from the principal | tainted unless human and the intent is trusted |
| hint | human principal, any time | `operator_human` | trusted (tainted on an ungated board) |

Origin and taint are set by the board from the principal and the node kind.
They are never read from input or from the journal.

## Controls

- **Strict targets and scope.** Intent targets are parsed by
  `governance/scope-match.ts` into a host, IP or CIDR (no URLs, userinfo, dot
  segments, hidden escapes, whitespace or shell metacharacters) and only the
  canonical form is stored. Paths on host targets refuse `.` and `..` segments
  and `%2e`, `%2f`, `%5c` and `%00` escapes. The shared URL parser, used by
  other scope checks, accepts only `http` and `https` schemes.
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
- **Limits.** Node count, total text bytes, journal events and writes per
  principal per window are capped (`limits.ts`, `limit_reached`). Every
  journaled event counts, so claim, release, conclude and reason-lock events
  are rate limited like writes. Workers and the system stop short of the
  node, event and text caps: a reserve (500 nodes, 1,000 events, 10% of the
  text budget, never more than half of a cap) is left for human hints,
  goals and lock changes, so a looping worker cannot lock the humans out. A
  full journal is a plain `limit_reached` refusal; it does not latch the board
  read-only (only a real write failure does). Reads are budgeted, with slots
  reserved for trusted nodes; `omittedNodes` reports what was left out.
- **Approval prompts are capped.** At most 5 prompts are pending at once
  across all intents (`maxPendingApprovals`); more claims are refused until
  one is answered or times out, so a worker cannot fatigue the human with a
  stream of prompts.
- **Approval does not block the board.** Human approval and gate calls run
  outside the board's critical section; a pending approval never blocks hints.
- **Gates must be async and non-blocking.** A gate's deadline is a timer, so a
  synchronous gate that blocks the event loop cannot be preempted (the board
  treats an over-time answer as a failure afterwards, but the stall has
  already happened). Run scans out of process.
- **Injected clocks are trusted, within bounds.** A reading that is not finite,
  is outside the Date range, or jumps more than a year ahead is refused with
  `bad_input` and not remembered. Timeouts are capped at 2^31-1 ms.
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
  current user, and is kept at mode 0600 (every file is created 0600, so there
  is no wider window). A single-writer lock file (`<path>.lock`, holding the
  pid and a random nonce) keeps out a second writer. The lock appears
  atomically (written to a temp file, then `link()`ed). A lock left by a dead
  process is taken over under a `.takeover` guard that serialises the removal,
  and every append and `close()` re-checks that the lock still carries this
  writer's nonce, so a writer that lost a race stops instead of interleaving.
  A guard left by a dead process is cleared the same way. Pid reuse can make
  a dead holder look alive; then remove the lock file by hand.
  A failed `open()` releases the lock. `board.close()` releases it.
- A crash-partial last line is ignored on load and cut before the next append.
  File size and event count are capped.
- If a journal write fails, the board refuses all later writes.
- Claims and the reason lock do not survive a restart. Nor does
  `humanApproved`: a finished intent comes back unapproved, because approval
  is never read from the journal. A reopened journal never re-runs a tool by
  itself; any new claim goes through the tier and approval checks again.
- Replay checks authority for every record, including `finding_linked` (the
  linker must have held the intent) and `anchor_added` (a human or that
  holder). A record that fails is quarantined with its dependents.
- Use a random key: `generateJournalKey()` returns 32 random bytes. The store
  checks only the length, because it cannot tell a random key from a chosen
  one.

### Tamper limits

The journal is tamper-evident, not tamper-proof. Someone with write access to
the file but not the key can do the following.

- **Edit or insert lines.** Each line's MAC chains over the previous line's
  stored MAC. An edited or inserted line fails verification and is
  quarantined on its own, with the records that depend on it; its neighbours
  still verify.
- **Delete from the middle or reorder lines.** The line after a gap fails its
  MAC and is quarantined. A reorder that puts a sequence number out of order
  is refused outright (`replay_failed`), so the whole `open()` fails rather
  than quarantining. With a head file (below), a missing line is also caught by
  the count.
- **Cut whole trailing lines.** The chain cannot see this; a prefix of a valid
  chain is a valid chain. A sealed head file (`<path>.head`: record count and
  last MAC, keyed) is the check. On load, a journal shorter than the head, or
  whose last MAC differs, is refused. Losing the last `intent_finished`
  reopens that intent, which could be claimed again; a low-tier tool would then
  re-run, so detection matters. Limits of the head: an attacker who can also
  restore an older head, or delete it, defeats it (a missing head is accepted,
  and recreated only if every record verified). The head is a convenience
  against accidental and casual cuts. A defence against a determined attacker
  needs an anchor outside the file, such as a copy of the head in another
  system. To accept an intentional cut, delete `<path>.head`.
- **Inject an unsealed line.** A bare line without a MAC is quarantined, and
  the line after it fails verification too, since the chain restarts from an
  empty MAC at a bare line. This costs availability, not integrity.
- **Rotate or lose the key.** A wrong key makes every record fail, and the
  head fails too, so the open is refused instead of quietly opening an empty
  board.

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
