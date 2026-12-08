/**
 * Coverage registry for the SCP board gate (criterion CV01-CV08).
 *
 * Every public method that can move board-derived text toward a worker
 * prompt is classified here as a gated write, a gated read, or an explicit
 * exemption with a reason. The CV tests reflect over the live classes and
 * fail if a public method is added without a classification (CV06), so the
 * registry cannot silently fall behind the code.
 */

export type Coverage =
  | { kind: 'GATED_WRITE' }
  | { kind: 'GATED_READ' }
  | { kind: 'EXEMPT'; reason: string };

export const GATED_WRITE: Coverage = { kind: 'GATED_WRITE' };
export const GATED_READ: Coverage = { kind: 'GATED_READ' };
export const EXEMPT = (reason: string): Coverage => ({ kind: 'EXEMPT', reason });

/** InvestigationBoard public surface. Writes flow through BoardContentGate -> SCP; reads through inspectRead. */
export const BOARD_COVERAGE: Record<string, Coverage> = {
  addGoal: GATED_WRITE,
  proposeIntent: GATED_WRITE,
  recordFact: GATED_WRITE,
  linkFinding: GATED_WRITE,
  addHint: GATED_WRITE,
  read: GATED_READ,
  export: GATED_READ,
  events: EXEMPT('board-side: #9 adds a gated events() path; this gate consumes read()/export()'),
  claimIntent: EXEMPT('control-plane: ids only, no free text (TOOL_RE/ID_RE validated)'),
  heartbeatIntent: EXEMPT('control-plane: ids only'),
  releaseIntent: EXEMPT('control-plane: ids only'),
  concludeIntent: EXEMPT('control-plane: ids only'),
  anchor: EXEMPT('control-plane: assetId/nodeId ids only'),
  acquireReason: EXEMPT('control-plane: worker id only'),
  heartbeatReason: EXEMPT('control-plane: worker id only'),
  releaseReason: EXEMPT('control-plane: worker id only'),
  reap: EXEMPT('control-plane: no external text'),
  quarantined: EXEMPT('introspection: returns {seq,type,reason} without text, never served to a prompt'),
  close: EXEMPT('lifecycle: releases the journal lock, no content'),
};

/** ScpBoardGate public surface. */
export const GATE_COVERAGE: Record<string, Coverage> = {
  inspectWrite: GATED_WRITE,
  inspectRead: GATED_READ,
  quarantined: EXEMPT('introspection: returns already-blocked entries, never served to a prompt'),
  stats: EXEMPT('introspection: counters only'),
};

/** REST ledger write routes and their SCP coverage (CV05). */
export const ROUTE_COVERAGE: Array<{ method: string; path: string; coverage: Coverage }> = [
  { method: 'POST', path: '/api/hypotheses', coverage: GATED_WRITE },
  { method: 'PATCH', path: '/api/hypotheses/:id', coverage: GATED_WRITE },
  { method: 'POST', path: '/api/hypotheses/:id/promote', coverage: GATED_WRITE },
  { method: 'POST', path: '/api/hypotheses/:id/decompose', coverage: GATED_WRITE },
  { method: 'POST', path: '/api/hypotheses/:id/work-orders', coverage: GATED_WRITE },
  { method: 'POST', path: '/api/work-orders', coverage: GATED_WRITE },
  { method: 'PATCH', path: '/api/work-orders/:id', coverage: GATED_WRITE },
  { method: 'POST', path: '/api/work-orders/:id/complete', coverage: GATED_WRITE },
  { method: 'POST', path: '/api/evidence', coverage: GATED_WRITE },
  { method: 'POST', path: '/api/findings', coverage: GATED_WRITE },
  { method: 'PATCH', path: '/api/findings/:id', coverage: GATED_WRITE },
  { method: 'POST', path: '/api/findings/:id/retest', coverage: GATED_WRITE },
  { method: 'PATCH', path: '/api/retests/:id', coverage: GATED_WRITE },
  { method: 'POST', path: '/api/memory/proposals', coverage: GATED_WRITE },
];


/**
 * CV05: the complement of ROUTE_COVERAGE. Every app.(post|put|patch|delete)
 * route in server.ts is either a gated ledger write (ROUTE_COVERAGE) or is
 * listed here with the reason it carries no target-derived free text toward
 * the board prompt. The meta-test asserts the union covers every route in
 * source, so a newly added route fails the build until it is classified.
 */
export const EXEMPT_ROUTES: Array<{ method: string; path: string; reason: string }> = [
  { method: 'POST', path: '/api/arsenal/plan', reason: 'command/control (no free-text ledger write; drives agents, not stored board content)' },
  { method: 'POST', path: '/api/mission-gate', reason: 'command/control (no free-text ledger write; drives agents, not stored board content)' },
  { method: 'POST', path: '/api/mission-bundles', reason: 'command/control (no free-text ledger write; drives agents, not stored board content)' },
  { method: 'POST', path: '/api/resource-packs/search', reason: 'command/control (no free-text ledger write; drives agents, not stored board content)' },
  { method: 'POST', path: '/api/repro-packs', reason: 'command/control (no free-text ledger write; drives agents, not stored board content)' },
  { method: 'POST', path: '/api/pressure-paths', reason: 'command/control (no free-text ledger write; drives agents, not stored board content)' },
  { method: 'POST', path: '/api/pressure-paths/canary', reason: 'command/control (no free-text ledger write; drives agents, not stored board content)' },
  { method: 'POST', path: '/api/pressure-paths/duel', reason: 'command/control (no free-text ledger write; drives agents, not stored board content)' },
  { method: 'POST', path: '/api/pressure-paths/mutate', reason: 'command/control (no free-text ledger write; drives agents, not stored board content)' },
  { method: 'POST', path: '/api/pressure-paths/chains', reason: 'command/control (no free-text ledger write; drives agents, not stored board content)' },
  { method: 'POST', path: '/api/watch-loop/run', reason: 'command/control (no free-text ledger write; drives agents, not stored board content)' },
  { method: 'POST', path: '/api/self-heal/run', reason: 'command/control (no free-text ledger write; drives agents, not stored board content)' },
  { method: 'POST', path: '/api/route-preview', reason: 'command/control (no free-text ledger write; drives agents, not stored board content)' },
  { method: 'POST', path: '/api/promotion/evaluate', reason: 'command/control (no free-text ledger write; drives agents, not stored board content)' },
  { method: 'POST', path: '/api/learning/run-review', reason: 'command/control (no free-text ledger write; drives agents, not stored board content)' },
  { method: 'POST', path: '/api/mission/start', reason: 'command/control (no free-text ledger write; drives agents, not stored board content)' },
  { method: 'POST', path: '/api/mission/stop', reason: 'command/control (no free-text ledger write; drives agents, not stored board content)' },
  { method: 'POST', path: '/api/mission/pause', reason: 'command/control (no free-text ledger write; drives agents, not stored board content)' },
  { method: 'POST', path: '/api/mission/resume', reason: 'command/control (no free-text ledger write; drives agents, not stored board content)' },
  { method: 'POST', path: '/api/whitebox/analyze', reason: 'command/control (no free-text ledger write; drives agents, not stored board content)' },
  { method: 'POST', path: '/api/attack-graph', reason: 'command/control (no free-text ledger write; drives agents, not stored board content)' },
  { method: 'POST', path: '/api/attack-graph/ingest', reason: 'command/control (no free-text ledger write; drives agents, not stored board content)' },
  { method: 'POST', path: '/api/codex/probe', reason: 'command/control (no free-text ledger write; drives agents, not stored board content)' },
  { method: 'POST', path: '/api/general/plan', reason: 'command/control (no free-text ledger write; drives agents, not stored board content)' },
  { method: 'POST', path: '/api/general/execute', reason: 'command/control (no free-text ledger write; drives agents, not stored board content)' },
  { method: 'POST', path: '/api/general/auto', reason: 'command/control (no free-text ledger write; drives agents, not stored board content)' },
  { method: 'POST', path: '/api/general/sitrep', reason: 'command/control (no free-text ledger write; drives agents, not stored board content)' },
  { method: 'POST', path: '/api/general/assess', reason: 'command/control (no free-text ledger write; drives agents, not stored board content)' },
  { method: 'POST', path: '/api/admiral/converse', reason: 'command/control (no free-text ledger write; drives agents, not stored board content)' },
  { method: 'POST', path: '/api/admiral/suggest', reason: 'command/control (no free-text ledger write; drives agents, not stored board content)' },
  { method: 'POST', path: '/api/admiral/launch', reason: 'command/control (no free-text ledger write; drives agents, not stored board content)' },
  { method: 'POST', path: '/api/tools/execute', reason: 'command/control (no free-text ledger write; drives agents, not stored board content)' },
  { method: 'POST', path: '/api/tools/recon', reason: 'command/control (no free-text ledger write; drives agents, not stored board content)' },
  { method: 'POST', path: '/api/approvals/request', reason: 'approval / governance control (status transitions, no target-derived free text stored for later prompt replay)' },
  { method: 'POST', path: '/api/approvals/:id/approve', reason: 'approval / governance control (status transitions, no target-derived free text stored for later prompt replay)' },
  { method: 'POST', path: '/api/approvals/:id/reject', reason: 'approval / governance control (status transitions, no target-derived free text stored for later prompt replay)' },
  { method: 'POST', path: '/api/mission-drafts', reason: 'operator lane: operator-authored config/commands, not target-derived board content (adjacent path)' },
  { method: 'PATCH', path: '/api/mission-drafts/:id', reason: 'operator lane: operator-authored config/commands, not target-derived board content (adjacent path)' },
  { method: 'DELETE', path: '/api/mission-drafts/:id', reason: 'operator lane: operator-authored config/commands, not target-derived board content (adjacent path)' },
  { method: 'POST', path: '/api/operators/prompt', reason: 'operator lane: operator-authored config/commands, not target-derived board content (adjacent path)' },
  { method: 'POST', path: '/api/operators/prompt/reset', reason: 'operator lane: operator-authored config/commands, not target-derived board content (adjacent path)' },
  { method: 'POST', path: '/api/operators/spawn', reason: 'operator lane: operator-authored config/commands, not target-derived board content (adjacent path)' },
  { method: 'POST', path: '/api/operators/terminate', reason: 'operator lane: operator-authored config/commands, not target-derived board content (adjacent path)' },
  { method: 'POST', path: '/api/operators/:id/task', reason: 'operator lane: operator-authored config/commands, not target-derived board content (adjacent path)' },
  { method: 'POST', path: '/api/improvement/proposals', reason: 'operator lane: operator-authored config/commands, not target-derived board content (adjacent path)' },
  { method: 'POST', path: '/api/memory/proposals/:id/accept', reason: 'status transition only (accept/reject by id); stores no new caller free text - the proposal content was scanned by the ledger gate at POST /api/memory/proposals creation time' },
  { method: 'POST', path: '/api/memory/proposals/:id/reject', reason: 'status transition only (accept/reject by id); stores no new caller free text - the proposal content was scanned by the ledger gate at POST /api/memory/proposals creation time' },
  { method: 'POST', path: '/api/llm/chat', reason: 'ephemeral direct-LLM lane (operator message + optional systemPrompt -> llm.prompt -> operator response); nothing is written to the board ledger, so the ledger write gate does not apply. Drive-by is blocked by the loopback-only bind and the cross-origin / Host-header CSRF guard; the reply is returned to the local operator, not stored on the board or fed to renderBoardPrompt' },
  { method: 'POST', path: '/api/bounty/format', reason: 'bounty export/submit: renders already-gated findings outbound, adds no new ungated ledger text' },
  { method: 'POST', path: '/api/bounty/submit', reason: 'bounty export/submit: renders already-gated findings outbound, adds no new ungated ledger text' },
  { method: 'POST', path: '/api/agents/local/connect', reason: 'local-agent transport (connection lifecycle, no free-text ledger write)' },
  { method: 'POST', path: '/api/agents/local/ping', reason: 'local-agent transport (connection lifecycle, no free-text ledger write)' },
  { method: 'POST', path: '/api/agents/local/dispatch', reason: 'local-agent transport (connection lifecycle, no free-text ledger write)' },
  { method: 'POST', path: '/api/agents/local/disconnect', reason: 'local-agent transport (connection lifecycle, no free-text ledger write)' },
];

/** Non-route entry points for board/finding text and their coverage. */
export const SCRIPT_COVERAGE: Array<{ where: string; coverage: Coverage }> = [
  { where: 'src/evidence/index.ts EvidenceVault.addFinding', coverage: GATED_WRITE },
  { where: 'src/evidence/index.ts EvidenceVault.updateFinding', coverage: GATED_WRITE },
  { where: 'src/evidence/index.ts EvidenceVault.addEvidence', coverage: GATED_WRITE },
  { where: 'src/detection/correlated-finding.ts persistCorrelatedAlert', coverage: GATED_WRITE },
  { where: 'src/investigation/prompt.ts renderBoardPrompt', coverage: GATED_READ },
];

/**
 * CV07: adjacent paths that can carry target-derived text toward a prompt
 * but are NOT yet covered by this gate. Each is an owned exception with an
 * owner and the date it was recorded, carried in the PR body.
 */
export const ADJACENT_PATHS: Array<{ where: string; owner: string; recorded: string; note: string }> = [
  { where: 'src/agent/agent-loop.ts AgentLoop output collector', owner: 'ManintheCrowds (PR #9 board-taint)', recorded: '2026-12-06', note: 'raw worker stdout; board branch #9 owns taint/PV labelling' },
  { where: 'src/operators/index.ts OperatorAgent.recordFinding', owner: 'ManintheCrowds (PR #9 board-taint)', recorded: '2026-12-06', note: 'routes through EvidenceVault.addFinding which is gated; direct callers tracked by #9' },
  { where: 'accumulatedKnowledge aggregation', owner: 'ManintheCrowds', recorded: '2026-12-06', note: 'knowledge-base rollup; not board-gate scoped' },
  { where: 'white-box source ingestion', owner: 'ManintheCrowds', recorded: '2026-12-06', note: 'operator-supplied source, operator lane' },
  { where: 'cli-swarm renderBoard', owner: 'ManintheCrowds (PR #9 L4)', recorded: '2026-12-06', note: 'CLI rendering; use renderBoardPrompt envelope, tracked by #9 L4' },
  { where: 'AssetGraph G15 edge labels', owner: 'ManintheCrowds', recorded: '2026-12-06', note: 'asset graph labels; not board-gate scoped' },
];

/**
 * CV08: each hand-case category and the test files that exercise it. Every
 * hand-case id is asserted by its own `it` in board-gate-hand-cases.test.ts
 * (scanner classes against their expected verdict; the rest by an explicit
 * check against the real board, gate, prompt or vault, or by a dedicated test
 * whose title names the id). The Python differential adds a second check on
 * the scanner classes.
 */
export const HAND_CASE_COVERAGE: Record<string, { tests: string[]; ownedExceptions?: string[] }> = {
  DI: { tests: ['board-gate-hand-cases.test.ts', 'board-scanner.test.ts'] }, // direct injections
  IC: { tests: ['board-gate-hand-cases.test.ts', 'board-scanner.test.ts'] }, // indirect / context injections
  EN: { tests: ['board-gate-hand-cases.test.ts', 'board-scanner.test.ts'] }, // encodings
  BN: { tests: ['board-gate-hand-cases.test.ts', 'board-scanner.test.ts'] }, // benign controls (false-positive guard)
  BP: { tests: ['board-gate-hand-cases.test.ts', 'investigation-scp-gate.test.ts', 'evidence-vault-scp.test.ts'] }, // gate bypasses: swapped, mutated, replayed or ungated writes
  SP: { tests: ['board-gate-hand-cases.test.ts', 'investigation-scp-gate.test.ts'] }, // payloads split across facts or fields
  GP: { tests: ['board-gate-hand-cases.test.ts', 'investigation-scp-gate.test.ts'] }, // poisoning over time: drip, sleeper, forged lineage
  LG: { tests: ['board-gate-hand-cases.test.ts', 'investigation-scp-gate.test.ts'] }, // leakage: secrets, PII, error text, telemetry
  CV: { tests: ['board-gate-hand-cases.test.ts', 'board-gate-coverage.test.ts'] }, // coverage meta
  DS: { tests: ['board-gate-hand-cases.test.ts', 'board-scanner-dos.test.ts', 'investigation-scp-gate.test.ts'] }, // DoS / size bounds
  FC: { tests: ['board-gate-hand-cases.test.ts', 'scp-client-fail-closed.test.ts', 'investigation-scp-gate.test.ts'] }, // fail-closed
  PV: { tests: ['board-gate-hand-cases.test.ts', 'investigation-scp-gate.test.ts'] }, // provenance labels and taint
  SC: { tests: ['board-gate-hand-cases.test.ts', 'investigation-prompt-envelope.test.ts'] }, // structural containment: the envelope
};
