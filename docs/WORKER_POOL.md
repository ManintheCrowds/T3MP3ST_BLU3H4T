# Worker pool and salvage

How local-agent work is scheduled, governed, timed out and salvaged. Code: `WorkerPool` and
`createGovernedAdmit` in `src/agent/local-agents.ts`; the same ideas for the specialist swarm in
`scripts/cli-swarm.mjs`. Tests: `src/__tests__/worker-pool.test.ts`,
`src/__tests__/pool-governed-admit.test.ts`, `src/__tests__/agent-spawn-hardening.test.ts`,
`src/__tests__/spawn-site-coverage.test.ts`, `src/__tests__/local-agent-timeouts.test.ts`,
`src/__tests__/swarm-pool.test.ts`, `src/__tests__/tw-scrub.test.ts`, and `npm run test:swarm`.

## `WorkerPool` (TypeScript)

| Concern | Behaviour |
|---|---|
| Snapshot | `submit()` takes a deep-frozen copy of the task; admit and every spawn see that copy, never the caller's live object. Non-finite numbers (`NaN`, `Infinity`) and a non-string prompt are rejected `INVALID_TASK`. |
| Priority | Pending tasks start highest `priority` first (default 0). Ties start in submission order. A requeued task goes to the back of its tier. |
| Caps | A global `concurrency` (default 4) and a per-agent `maxRunning` (default 2). A task whose agent is busy never blocks a runnable task behind it. At most `maxQueue` tasks (default 1000) may wait; a submit past it is rejected `QUEUE_FULL`. Output buffers are capped on append. |
| Agent choice | A task may pin an `agent`. Otherwise the highest-priority ready agent with a free slot is used (defaults: claude 30, codex 20, hermes 10; override with `agents`). |
| Health | `healthCheck()` runs once (`detectLocalAgents`, no quota spent). Agents that are not installed and authed are never used. An agent with 3 consecutive hard failures is benched. Timeouts never bench. |
| Timeout | Per task, `timeoutMs` (default 120 s, clamped to 1 ms to 1 h). Children are spawned in their own process group; when the timeout elapses the whole group gets SIGKILL and the streams are closed, so a backgrounded grandchild cannot keep the task running. The result keeps the partial stdout and a scrubbed stderr tail. |
| Gate | `admit` is awaited before every spawn and is fail-closed. With no `admit`, every spawn is denied `NO_ADMIT` unless `unsafeNoAdmit: true` is set (tests, offline tooling), and even then only first runs go: salvage and requeue never run without a gate. |
| Drain | `drain(reason)` cancels pending tasks and marks running ones stopped: they finish, but get no salvage pass, no requeue, and no spawn after an admit that was still deciding. |
| Settling | `submit()` always resolves: a throwing or rejecting `deps.run`, admit or health check becomes a result, never a pending promise. |

### Spawn hardening

Every spawn of a local agent (pool, `/dispatch`, the LLM backend through `runLocalAgent`) gets:

- **Environment:** an allow-list (`PATH`, `HOME`, locale, proxy and CA variables, `LC_*`). `GITHUB_TOKEN`,
  `AWS_*` and provider keys never reach the child, so the CLI uses its own login. An operator can allow
  more variable names with `T3MP3ST_AGENT_ENV_ALLOW=NAME1,NAME2`; provider keys cannot be added that way.
- **Working directory:** a fresh private scratch directory, removed afterwards.
- **Binary:** resolved to an absolute path from `PATH`; rejected if world-writable, group-writable by a
  group other than ours, or owned by someone other than us or root.
- **Prompt:** on stdin for claude and codex (never in argv, so `ps` does not show it); hermes takes it as
  the value of `-z`, with a leading space if it starts with `-`. Model names are validated.
- **Flags** (`leastPrivilegeFlags`):
  - codex: `--sandbox read-only`, `-c approval_policy="never"`, `--skip-git-repo-check`.
  - claude: `--permission-mode default --strict-mcp-config --disallowedTools …` (shell, edit, write and
    web tools); the conclude pass also denies read and search tools.
  - hermes: no extra flags. The pool **never** passes `--yolo`, even when the operator has set
    `T3MP3ST_HERMES_YOLO=1`. That opt-in still applies to direct `runLocalAgent` callers outside the pool.
- **Unverified:** the flag names above match each CLI's documented options, but their exact behaviour in
  the installed CLI versions was not exercised in CI (no real agent runs there). Check them after a CLI
  upgrade.

Owned exceptions, listed in `spawn-site-coverage.test.ts` and not routed through the pool: the codex
spawns in `src/server.ts` and `src/llm/index.ts` (they still pass the full `process.env`), and server
`/dispatch`, `/ping` and the LLM `localAgentChat` path, which have no pool admit. Follow-ups.

### Governance is re-checked on every spawn

The first run, each requeue (`stage: 'requeue'`) and each conclude pass (`stage: 'salvage'`) all go
through `admit` with `{ task, agent, attempt, stage, prompt, model, digest, signal, timeoutMs }`.
`digest` is the sha256 of agent, model, stage and prompt, so an approval is bound to exactly what will
run. Only `allow === true` admits.

`createGovernedAdmit({ gate, hitl })` decides on the declared work, `task.work = { tool, target }`, plus
the exact prompt, never a free label:

| Code | When |
|---|---|
| `NO_TOOL` / `UNREGISTERED_TOOL` | no `work.tool`, or one the risk-tier registry does not know |
| `BAD_TARGET` | the target has characters a host, IP or CIDR cannot have (whitespace, `;`, `$()`, `@`, …) |
| `NO_TARGET` | the tier (the max of the tool's tier and what the prompt implies) is med or high and no target is named |
| `PROMPT_OUT_OF_SCOPE` / `OUT_OF_SCOPE` | any host the prompt names, or the target, is outside the authorized scope (every tier) |
| `GATE_BLOCKED` | `RiskTierGate.checkGate` refuses |
| `NO_APPROVAL_CHANNEL` / `APPROVAL_DENIED` | high tier: no HITL wired, or the human did not answer a strict `true` |

Scope is checked before a human is ever asked. The approval text is a fixed, escaped template. When the
pool's admit times out, the HITL request is withdrawn, so a late approval cannot act on it.

Every rejection reason is `CODE: text`. Pool-level codes also include `NO_ADMIT`, `ADMIT_TIMEOUT`,
`ADMIT_ERROR` (an admit that threw; the exception text is never copied), `DENIED` (a custom admit reason
without a code, reduced to one capped line), `INVALID_TASK` and `QUEUE_FULL`.

### Salvage

Triggers: the task timed out, or it finished but `validate(output)` returned false.
Hard failures (non-zero exit, spawn error) are not salvaged or requeued. Salvage needs a `validate`
function; without one it is skipped.

1. Keep the partial output and the notes (stderr), scrubbed of credential shapes (best effort: bearer
   and basic tokens, provider and GitHub tokens, AWS key ids, JWTs, PEM blocks, URL userinfo, Slack
   webhooks, labelled secrets, long hex runs).
2. If `validate` accepts the partial output as is, report it. No model call.
3. Otherwise, if there is anything to conclude from and `admit` allows stage `salvage`, run one short
   conclude pass (default 30 s) on the same agent. Its prompt carries the partial data in a nonce fence
   (one JSON string per block, a random marker absent from the data), forbids tools and exploration,
   and asks only for what the data already supports. The original task is never cut; only the data is.
4. A usable answer is reported as `outcome: 'salvaged'`, `salvaged: true`, with the text in `recovered`
   and `output: ''`, so a caller reading only `output` gets nothing. It is **unverified**; run your own
   checks (scope, quote gate) as for any claim.
5. Nothing usable: if attempts remain and `admit` allows stage `requeue`, the task is requeued with
   the stopped attempt attached as fenced untrusted data. An `ok` answer to such a prompt carries
   `carriedUntrusted: true`: treat it like a salvaged claim. Otherwise the task is reported as
   `timed_out` (or `failed` for unusable output) together with the salvage report.

`maxAttempts` defaults to 1 (never requeue) and is capped at 5. `requeueTimeoutFactor` (default 1,
max 4) lengthens the timeout on each retry.

## `cli-swarm.mjs`

- Priority: lenses with open leads first, lenses lost last round before all of them, and the most
  severe candidates vetted first.
- `--task-timeout-min` (default 10) bounds every specialist and skeptic call. A timeout kills the
  child's process group and resolves on the timer.
- Every spawn builds its argv in `codexArgs()`: read-only sandbox, approval never, no bypass flags. The
  prompt goes on stdin; the env is the same allow-list as above; output goes to a private directory.
- Salvage (`--salvage-timeout-min`, default 3): a specialist that timed out or returned unparseable
  output gets one conclude pass. `--max-attempts N` (default 1, cap 5) requeues an unrecoverable
  specialist.
- Findings from a conclude pass (`origin: 'salvaged'`) or from a requeue that carried earlier output
  (`origin: 'carried'`) are flagged `carriedUntrusted` and must quote real code from the target
  (`exact_code` found within 10 lines of the cited line, in a regular file of at most 2 MB, path-confined
  and symlink-safe) before they may even become a lead. Then they take the same path as any finding:
  scope filter, dedupe, skeptic.
- Agent-written text never enters a later prompt unfenced. The lead board shows only structured fields
  (CWE id, file, line, confidence) per item; titles, reachability and guards go into one nonce-fenced
  data block, capped. A salvaged or carried finding's free text is withheld from the board entirely.
  The skeptic's claim and the triage notes are fenced the same way.
- Rate-limit detection matches only a short reply with no findings that is a backend error (it starts
  with a usage-limit or quota message, has an `error:` line about it, or a JSON `type`/`code`/`status`
  of `rate_limit…`, `insufficient_quota` or `429`), never `429` or "rate limit" inside a finding. Rate-limit replies and spawn errors are never salvaged or retried. The skeptic is never
  salvaged: a skeptic that cannot answer keeps its finding for human review, as before.

### Verdicts and exit codes

| Verdict | Exit | When |
|---|---|---|
| `FINDINGS` | 0 | at least one confirmed finding |
| `CLEAN` | 0 | no findings and every lens finished |
| `INVALID_DEGRADED` | 4 | a fatal error, or half or more of the backend calls failed (rate limit, crash, lost) |
| `CLEAN_PARTIAL` | 5 | no findings, but some lens was salvaged, lost, or hit a backend failure |

Exit 2 is bad input and 3 a backend error before any verdict. An unknown verdict never exits 0.
A salvaged or lost sweep is never listed as a clean lens.

## Not in scope

Sessions are not resumed: the agent CLIs here run one-shot, so the conclude pass is a new short call
that carries the partial text, not a continuation. Whether a partial exists depends on how much the
CLI streams to stdout before the kill. The scope matcher's own parsing fix is on #9 (M8); this branch
denies the known bypass shapes earlier, at `BAD_TARGET`.
