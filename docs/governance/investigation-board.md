# Investigation Board

The investigation board turns a mission's investigation graph into a shared,
governed blackboard. Defensive workers coordinate only through what is on the
board, which is the "stigmergic coordination for defenders" idea in
[VISION.md](../../VISION.md) (Vector 2) made concrete: a worker deposits a fact,
the next reasoning pass reads it and proposes new intents, and other workers
claim those intents.

Code: `src/investigation/` (`board.ts`, `lease.ts`, `claim-gate.ts`,
`content-gate.ts`, `events.ts`, `store.ts`, `export.ts`).

## What is on the board

| Node | Who writes it | Notes |
|---|---|---|
| goal | operator | What the mission is trying to settle. |
| intent | reason-lock holder | A direction to investigate, with a `target` and a `tool`. Comes from a goal (`spawns`) or a fact (`derived_from`). |
| fact | worker holding a live claim on the intent | Linked by `yields`. |
| finding | any author | An evidence-vault finding id linked by `proves`. Verification stays with the quote gate. |
| hint | human, any time | Free text with a creator and time, optionally `informs` another node. Never waits on a claim or lock. |

## Controls

- **Scope at proposal and at claim.** An intent whose target is outside the
  mission scope is refused when proposed and stores nothing. The target is
  checked again when a worker claims it.
- **Risk tier and HITL at claim.** The intent's tool goes through the existing
  `RiskTierGate`. Unknown tools stay high tier. A high-tier claim needs
  `HITLGateManager.requestApproval`; with no HITL gate, a denial, a timeout or
  an error, the claim is refused. An out-of-scope claim never reaches a human.
- **Leases.** A claim is a lease with a heartbeat. A claim whose heartbeat goes
  stale is reaped back to open, and its old holder gets `expired`. Only the
  holder can record facts on, release or conclude the intent.
- **One reason lock per mission.** Only its holder may propose intents. It is
  also a lease with a heartbeat.
- **Approval does not block the board.** Human approval runs outside the board's
  critical section, and the claim is re-checked afterwards, so a racing worker
  cannot double-claim and hints keep flowing while a human decides.

## Persistence and export

- `InvestigationBoard.open(options, new JsonlBoardStore(path))` replays a JSONL
  journal (one validated event per line, file mode 0600) before accepting
  writes. A corrupt line fails the load; only an unterminated final line from a
  crash is skipped. Claims and the reason lock do not survive a restart.
- If a journal write fails, the board refuses all later writes.
- `board.export(reader, 'json' | 'mermaid')`. Mermaid output carries structure
  only, never free text.

## The content-gate seam

> **S7 — SCP content gate.** The seam below is now backed by
> `ScpBoardGate` (`src/investigation/scp-gate.ts`). See
> [board-scp-gate.md](board-scp-gate.md) for the verdict table, the prompt
> envelope, timing bounds and owned exceptions.


Every board read and write passes through one `BoardContentGate`, passed as the
`contentGate` board option. It defaults to a pass-through.

```ts
interface BoardContentGate {
  inspectWrite(write: BoardWrite): Promise<BoardWriteVerdict>; // sink 'state'
  inspectRead(read: BoardRead): Promise<BoardReadVerdict>;     // sink 'llm_context'
}
```

- `inspectWrite` runs before any goal, intent, fact or hint text is stored. It
  gets the mission, node kind, author, text and, for intents, the target and
  tool. Returning `{ action: 'allow', text }` stores `text` (so a gate can mask
  or sanitize); `{ action: 'reject', reason }` stores nothing.
- `inspectRead` runs on every `read()` and `export()`, with the whole view, before
  it leaves the board. It can return a modified view or reject the read.
- Journal replay does not re-run the gate. Content in the journal passed
  `inspectWrite` when it was written, and every read still passes `inspectRead`.
  The SCP change may choose to re-screen on load as well.

An SCP-backed gate would call `SCPClient.runPipeline(text, 'state')` in
`inspectWrite` and `runPipeline(JSON.stringify(view), 'llm_context')` in
`inspectRead`. That wiring, and the quarantine behavior, belong to the follow-up
change.

## Not in this change

- Worker pool, per-task timeouts and a salvage pass for timed-out work
  (follow-up PR).
- Token budgets, a noise governor and multi-provider worker rotation.
- A War Room view of the board. Exports are the read path for now.
- Hard-stop cancellation of in-flight workers.
