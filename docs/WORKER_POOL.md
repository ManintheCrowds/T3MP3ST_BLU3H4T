# Worker pool and salvage

How local-agent work is scheduled, timed out and salvaged. Code: `WorkerPool` and
`createGovernedAdmit` in `src/agent/local-agents.ts`; the same ideas for the specialist swarm in
`scripts/cli-swarm.mjs`. Tests: `src/__tests__/worker-pool.test.ts`,
`src/__tests__/local-agent-timeouts.test.ts`, `src/__tests__/swarm-pool.test.ts`, and
`npm run test:swarm`.

## `WorkerPool` (TypeScript)

| Concern | Behaviour |
|---|---|
| Priority | Pending tasks start highest `priority` first (default 0). Ties start in submission order. A requeued task goes to the back of its tier. |
| Caps | A global `concurrency` (default 4) and a per-agent `maxRunning` (default 2). A task whose agent is busy never blocks a runnable task behind it. |
| Agent choice | A task may pin an `agent`. Otherwise the highest-priority ready agent with a free slot is used (defaults: claude 30, codex 20, hermes 10; override with `agents`). |
| Health | `healthCheck()` runs once (`detectLocalAgents`, no quota spent). Agents that are not installed and authed are never used. An agent with 3 consecutive hard failures is benched. Timeouts never bench. |
| Timeout | Per task, `timeoutMs` (default 120 s, clamped to 1 ms to 1 h). The child gets SIGKILL when it elapses. The result keeps the partial stdout and a scrubbed stderr tail. |
| Gate | `admit` is awaited before every spawn and is fail-closed (throw, timeout or a non-`allow: true` answer denies). |

### Governance is re-checked on every spawn

The first run, each requeue (`stage: 'requeue'`) and each conclude pass (`stage: 'salvage'`) all go
through `admit`. `createGovernedAdmit({ gate, hitl })` wires it to the existing stack:

- no governed tool name in `task.meta.tool`: denied
- med-tier tool with no `task.meta.target`: denied (the gate alone would skip the scope check)
- med-tier tool out of scope: denied by `RiskTierGate`
- high-tier or unknown tool: needs a human through `HITLGateManager`; with no HITL wired it is denied
- a requeue or salvage pass gets a fresh decision, so a scope change or a refused approval stops it

Without an `admit` hook the pool still runs first attempts (the old `runLocalAgent` behaviour), but
**salvage and requeue are skipped**: a model call nobody re-checked is never made.

### Salvage

Triggers: the task timed out, or it finished but `validate(output)` returned false.
Hard failures (non-zero exit, spawn error) are not salvaged or requeued.

1. Keep the partial output and the scrubbed notes.
2. If `validate` accepts the partial output as is, report it. No model call.
3. Otherwise, if there is anything to conclude from and `admit` allows stage `salvage`, run one short
   conclude pass (default 30 s) on the same agent. Its prompt fences the partial data as untrusted,
   forbids tools and exploration, and asks only for what the data already supports.
4. A usable answer is reported as `outcome: 'salvaged'`, `salvaged: true`. It is **unverified**; run
   your own checks (scope, quote gate) as for any claim.
5. Nothing usable: if attempts remain and `admit` allows stage `requeue`, the task is requeued with
   the stopped attempt attached as fenced untrusted data. Otherwise it is reported as `timed_out`
   (or `failed` for unusable output) together with the salvage report.

`maxAttempts` defaults to 1 (never requeue) and is capped at 5. `requeueTimeoutFactor` (default 1,
max 4) lengthens the timeout on each retry.

Give tasks a `validate` function. Without one, any non-empty conclude reply counts as usable.

## `cli-swarm.mjs`

- Priority: lenses with open leads first, lenses lost last round before all of them, and the most
  severe candidates vetted first.
- `--task-timeout-min` (default 10) bounds every specialist and skeptic call.
- Salvage (`--salvage-timeout-min`, default 3): a specialist that timed out or returned unparseable
  output gets one conclude pass. Findings from it are flagged `salvaged`, must quote real code from the
  target (`exact_code` found in the cited file, path-confined and symlink-safe), and then take the
  same path as any finding: scope filter, dedupe, skeptic.
- `--max-attempts N` (default 1, cap 5) requeues an unrecoverable specialist.
- A salvaged or lost sweep is incomplete: never listed as a clean lens, and a run with no findings
  reports `CLEAN_PARTIAL`, not `CLEAN`.
- Rate-limit replies and spawn errors are never salvaged or retried. The skeptic is never salvaged: a
  skeptic that cannot answer keeps its finding for human review, as before.
- Every spawn builds its argv in `codexArgs()`: read-only sandbox, approval never, no bypass flags.

## Not in scope

Sessions are not resumed: the agent CLIs here run one-shot, so the conclude pass is a new short call
that carries the partial text, not a continuation. Whether a partial exists depends on how much the
CLI streams to stdout before the kill.
