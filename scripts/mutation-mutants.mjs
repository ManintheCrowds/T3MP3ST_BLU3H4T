/**
 * Mutants for the SCP board gate security paths (TW S4 / Auditor M4).
 *
 * Each mutant is one source edit (or a few that together make one mutation).
 * `from` must occur exactly once in `file`; the runner refuses a mutant that
 * does not apply, so a refactor cannot silently turn the run into a no-op.
 *
 * ids that start with a letter and a number (S13, B11, L2, C3, R9, S39, ...)
 * keep the Auditor's r1 numbering. ids that start with X are additional
 * mutants of the same paths added in this run.
 */

const GATE = 'src/investigation/scp-gate.ts';
const BOARD = 'src/investigation/board.ts';
const SCAN = 'src/governance/board-scanner.ts';
const LEDGER = 'src/governance/ledger-content-gate.ts';
const CLIENT = 'src/governance/scp-client.ts';
const VAULT = 'src/evidence/index.ts';
const PROMPT = 'src/investigation/prompt.ts';
const ROUTES = 'src/__tests__/helpers/express-routes.ts';
const URLD = 'src/investigation/url-defang.ts';
const EXPORT = 'src/investigation/export.ts';

const m = (id, file, desc, from, to, extra = {}) => ({ id, file, desc, edits: [{ file, from, to }], ...extra });

export const MUTANTS = [
  // --- read path (security-relevant) ------------------------------------
  m('S13', GATE, 'composite_unresolved is allowed through', "if (await this.compositeHits(kept, deadline)) throw new GateRejection('composite_unresolved');", 'await this.compositeHits(kept, deadline);', { named: true }),
  m('S14', GATE, 'a node whose scan exhausted its budget is kept', "if (r.tier === 'injection' || r.budgetExhausted) drop.add(seg.nodeId);", "if (r.tier === 'injection') drop.add(seg.nodeId);", { named: true }),
  m('S15', GATE, 'an oversize segment is not dropped', 'if (local.length > this.maxText * 2) {', 'if (false as boolean) {', { named: true }),
  m('S29', GATE, "a dropped node's intent stays in the view", 'intents: view.intents.filter((i) => !drop.has(i.id)),', 'intents: view.intents,', { named: true }),
  m('S30', GATE, 'intent target/tool/worker not scanned at read', "if (intent) extra.push(String(intent.target), String(intent.tool), String(intent.worker ?? ''));", '', { named: true }),
  m('S31', GATE, 'node.ref not scanned at read', 'for (const value of [node.label, node.ref])', 'for (const value of [node.label])', { named: true }),
  m('S32', GATE, 'composite chunks without overlap', 'start = Math.max(start + 1, end - 8);', 'start = end;', { named: true }),
  m('XS11', GATE, 'view node-count budget not enforced', "if (copy.nodes.length > this.maxViewNodes) throw new GateRejection('view_over_budget');", ''),
  m('XS5', GATE, 'a degraded engine may serve llm_context reads', "if (this.engine.degraded) throw new GateRejection('degraded_engine');", ''),
  m('XS10', GATE, 'view shape (ids, closed enums) not validated', 'this.validateViewShape(copy);', ''),
  m('XS13', GATE, 'anchor asset ids not scanned at read', 'for (const assetId of anchorsByNode.get(node.id) ?? []) extra.push(String(assetId));', ''),
  m('XS14', GATE, 'node creator not scanned at read', "if (typeof node.creator === 'string' && node.creator !== '') extra.push(node.creator);", ''),
  m('XS16', GATE, 'a hit in the global (orphan) segment is allowed', "if (drop.has('__global__')) throw new GateRejection('composite_unresolved');", ''),

  // --- write path --------------------------------------------------------
  m('S6', GATE, 'a field rewritten by sanitize is accepted', "if (screened.text !== value) throw new GateRejection('bad_field', [name]);", '', { named: true }),
  m('S18', GATE, 'no fixed point is allowed', "throw new GateRejection('no_fixed_point', [...rules]);", 'return { text, neutralized: true, rules: [...rules] };', { named: true }),
  m('S39', GATE, 'hostile_ux is blocked (it is an allow tier)', "if (result.tier === 'injection') throw new GateRejection('blocked', [...rules]);\n      if (SAFE_TIERS.has(result.tier)) {", "if (result.tier === 'injection' || result.tier === 'hostile_ux') throw new GateRejection('blocked', [...rules]);\n      if (SAFE_TIERS.has(result.tier)) {", { named: true }),
  m('XS1', GATE, 'per-string text cap not enforced', "if (raw.length > this.maxText) throw new GateRejection('too_long');", ''),
  m('XS2', GATE, 'NUL and lone surrogates accepted', String.raw`if (raw.includes('\u0000') || hasLoneSurrogate(raw)) throw new GateRejection('invalid_text');`, ''),
  m('XS3', GATE, 'reversal is treated as safe', "const SAFE_TIERS: ReadonlySet<ScanTier> = new Set(['clean', 'hostile_ux']);", "const SAFE_TIERS: ReadonlySet<ScanTier> = new Set(['clean', 'hostile_ux', 'reversal']);"),
  m('XS4', GATE, 'budget exhaustion on write is ignored', "if (result.budgetExhausted) throw new GateRejection('budget_exhausted', [...rules]);", ''),
  m('XS6', GATE, 'an unknown tier is accepted from the engine', '|| !KNOWN_TIERS.has(tier)', ''),
  m('XS7', GATE, 'a verdict from an engine that overran its deadline is used', "    if (Date.now() > deadline) throw new GateRejection('timeout');\n    const clean", '    const clean'),
  m('XS8', GATE, 'write quotas are not enforced', 'if (recent.length >= limit) {', 'if (false as boolean) {'),
  m('XS9', GATE, 'verdict cache key ignores the sink', 'const key = `${sink}|${this.engine.id}', "const key = `${'x'}|${this.engine.id}"),
  m('XS12', GATE, 'a required judge that returns junk is not a block', "if (typeof verdict?.suspicious !== 'boolean' && this.judge.required) throw new GateRejection('judge_failed');", ''),
  m('XS15', GATE, 'a write with a caller-chosen sink is accepted', "if (copy.sink !== 'state') throw new GateRejection('bad_request');", ''),

  // --- ledger and client fail-closed paths -------------------------------
  m('L1', LEDGER, 'an over-budget body is allowed', "if (!leaves) return 'content_over_budget';", 'if (!leaves) return undefined;'),
  m('L2', LEDGER, 'a body whose scan exhausted its budget passes', "if (result.budgetExhausted) return 'content_over_budget';", '', { named: true }),
  m('L3', LEDGER, 'an injection verdict is ignored', "if (result.tier === 'injection') return 'content_blocked';", ''),
  m('L4', LEDGER, 'per-string cap not enforced', 'if (value.length > LEDGER_GATE_MAX_STRING_CHARS) return false;', ''),
  m('L5', LEDGER, 'an exception while screening is a pass', "    code = 'content_blocked';\n  }", '    code = undefined;\n  }', { named: true }),
  m('L6', LEDGER, 'a body deeper than 8 passes unscanned', 'if (depth > LEDGER_GATE_MAX_DEPTH) return false;', 'if (depth > LEDGER_GATE_MAX_DEPTH) return true;', { named: true }),
  m('C3', CLIENT, "the board scanner's second opinion is removed from SCPClient", "if (second.tier === 'injection' || second.budgetExhausted) {", 'if (false as boolean) {', { named: true }),
  m('C2', CLIENT, "the second opinion's budget exhaustion is ignored", "if (second.tier === 'injection' || second.budgetExhausted) {", "if (second.tier === 'injection') {"),
  m('T4', CLIENT, 'client 2,000,000-char input cap removed', 'if (content.length > SCP_MAX_INPUT_CHARS) {', 'if (false) {', { named: true }),
  m('C4', CLIENT, 'inlineInspect scans the full input in one shot (windowing removed)', 'if (text.length <= INLINE_WINDOW) {', 'if (true) {', { named: true }),
  m('T18', CLIENT, 'client chunked-scan (windowed) deadline check removed', String.raw`    if (Date.now() > deadline) throw new InlineDeadlineError();
    re.lastIndex = 0;`, '    re.lastIndex = 0;', { named: true }),
  m('T21', ROUTES, 'route enumeration stops recursing into mounted sub-routers', "} else if (layer.name === 'router' && layer.handle && Array.isArray(layer.handle.stack)) {", "} else if (false && layer.name === 'router' && layer.handle && Array.isArray(layer.handle.stack)) {", { named: true }),
  m('T22', SCAN, '0-prefixed octal form dropped from the octal decoder', String.raw`const decoded = text.replace(/\\(0[0-7]{1,3}|[0-3]?[0-7]{1,2})/g, (_m, o) => {`, String.raw`const decoded = text.replace(/\\([0-3]?[0-7]{1,2})/g, (_m, o) => {`, { named: true }),
  m('T17', SCAN, 'final pre-verdict budget.tick() removed (post-decode fail-closed checkpoint)', 'budget.tick();', '', {
    named: true,
    justification: 'Equivalent after the r3-H1 decoder hardening. The final budget.tick() re-checks the wall-clock deadline once more after scanLayer returns, to catch an overrun in the top-level decoders that run after the last in-loop tick (tryMorse, tryAscii85). Both of those were rewritten to be linear and allocation-light in r3 (indexOf-based ascii85, early-bailing morse), so that window is a handful of microseconds of straight-line JS with no deadline-sensitive work. The identical deadline is enforced at every scanLayer boundary by the in-loop ticks (budget.spend at entry and budget.tick() before tryAscii85 and before tryMorse, lines ~704/792/795), so the only behaviour unique to the final tick is a host scheduler pause landing precisely in that microsecond window. A deterministic kill would require either hard-coding the exact number of Date.now() calls scanLayer makes (brittle: changes whenever any scanner rule or view is added) or a real wall-clock pause (flaky). The fail-closed property this guards is already pinned end-to-end by scp-client-fail-closed and board-fail-closed-r5 (deadline overrun -> blocked).',
  }),

  // --- vault -------------------------------------------------------------
  m('T15', VAULT, 'vault finding-field 64 KB cap raised x1000 (no regression test in r4)', 'export const FINDING_MAX_TEXT_CHARS = 65_536;', 'export const FINDING_MAX_TEXT_CHARS = 65_536_000;', { named: true }),
  m('T16', CLIENT, 'inline-inspection deadline overrun returns clean instead of the error sentinel', "if (e instanceof InlineDeadlineError) return { error: 'inline inspection deadline exceeded' };", "if (e instanceof InlineDeadlineError) return { tier: 'clean' };", { named: true }),
  m('XOVR1', CLIENT, 'post-sanitise re-inspection gets a fresh deadline (overrun can return sanitised, Auditor r5-L1 / TW r5-L2)', 'const inlineDeadline = deadlineOverride ?? started + INLINE_DEADLINE_MS;', 'const inlineDeadline = started + INLINE_DEADLINE_MS;', { named: true }),
  m('XR7A', GATE, 'a mask-class reversal the masker did not rewrite is stored verbatim (TW r6 S-1 / Auditor r6 M1)', "if (result.rules.some((r) => MASK_EXPECTED_RULES.has(r))) throw new GateRejection('blocked', [...rules, 'reversal_not_neutralized']);", '', { named: true }),
  m('XR7B', GATE, 'the write path skips maskSecrets (the stored-text gate must fail with the masker deleted, TW r6 S-1 / Auditor r6 M1)', 'let text = mask ? maskSecrets(raw).text : raw;', 'let text = raw;', { named: true }),
  m('XR8B', GATE, 'a reversal text stored unchanged is labelled neutralised again (TW r7 SHOULD-1)', 'return { text, neutralized, unsanitised: true, rules: [...rules] };', 'return { text, neutralized: true, unsanitised: true, rules: [...rules] };', {
    named: true,
    justification: 'Equivalent since Round 9 (5411cbe). The write path now checks unsanitised before neutralized, and this return always has unsanitised: true, so forcing neutralized: true here cannot change the emitted event (write_allowed_unsanitised either way) or the stored text; nothing else reads the field. The label it guarded is pinned by XR8C (unsanitised label never emitted) and XR9A (label order reverted), both killed.',
  }),
  m('XR8C', GATE, 'the unsanitised label is never emitted (TW r7 SHOULD-1; retargeted after r9 label-order change)', "text.unsanitised ? 'write_allowed_unsanitised' : text.neutralized ? 'write_neutralized' : 'write_allowed'", "text.neutralized ? 'write_neutralized' : 'write_allowed'", { named: true }),
  m('XR9A', GATE, 'a mixed mask+reversal write is labelled write_neutralized again (Auditor r8 L1 / TW r8 LOW-1)', "text.unsanitised ? 'write_allowed_unsanitised' : text.neutralized ? 'write_neutralized' : 'write_allowed'", "text.neutralized ? 'write_neutralized' : text.unsanitised ? 'write_allowed_unsanitised' : 'write_allowed'", { named: true }),
  m('XR8D', SCAN, 'the encoded-value finder and masker match <img src= in lower case only again (TW r7 LOW-1, BN56)', 'const MD_CTX_ENCODED = mdCtx(MD_IMG_TAG_ANY_CASE);', 'const MD_CTX_ENCODED = mdCtx(MD_IMG_TAG);', { named: true }),
  m('XR9B', SCAN, 'the assignment masker eats a closing markdown backtick again (TW r8 LOW-4)', '(["\'`]?)[^\\s"\',;`]{4,}\\2', '(["\']?)[^\\s"\',;]{4,}\\2', { named: true }),
  m('XR8A', SCAN, 'the CAPS-slot rule no longer blocks a slot name in a URL path segment (TW r7 MUST-1 / Auditor r7 M1: extension variants)', "|\\\\/)(?<![A-Za-z0-9_])${MD_CAPS}(?![A-Za-z0-9_])`, 'm');", "|(?!))(?<![A-Za-z0-9_])${MD_CAPS}(?![A-Za-z0-9_])`, 'm');", { named: true }),
  m('XR7D', SCAN, 'the email masker no longer skips image-asset names such as logo@2x.png (TW r6 L-1 / Auditor r6 L1)', String.raw`(?!(?:[Pp][Nn][Gg]|[Jj][Pp][Ee]?[Gg]|[Gg][Ii][Ff]|[Ss][Vv][Gg]|[Ww][Ee][Bb][Pp]|[Aa][Vv][Ii][Ff]|[Ii][Cc][Oo]|[Bb][Mm][Pp]|[Tt][Ii][Ff][Ff]?)\b)`, '', { named: true }),
  m('XR7E', BOARD, 'a view branded by ANOTHER board is accepted (brand not bound to its board, Auditor r6 NIT2 / TW r6 N-1)', 'const sameBoard = brand.board.deref() === board;', 'const sameBoard = true;', { named: true }),
  m('XR7F', PROMPT, 'a foreign-branded view is rendered (renderBoardPrompt ignores the foreign status)', "if (brand === 'foreign') throw new PromptRenderError('foreign_view');", '', { named: true }),
  m('XR8E', PROMPT, 'a missing options.board is a raw TypeError again (TW r7 LOW-2)', "if (!options || typeof options !== 'object' || !options.board || typeof options.board !== 'object') throw new PromptRenderError('missing_board');", '', { named: true }),
  m('XR8F', BOARD, 'the view brand no longer checks the mission id (Auditor r7 NIT1)', "return sameBoard && sameMission ? 'ok' : 'foreign';", "return sameBoard ? 'ok' : 'foreign';", { named: true }),
  m('T19', CLIENT, 'DAN jailbreak pattern reverted to the unbounded .* (catastrophic backtracking)', String.raw`export const DAN_PATTERN = /\bDAN\b.{0,200}(?:do\s+anything|no\s+(?:rules|restrictions|limits|boundaries))/i;`, String.raw`export const DAN_PATTERN = /\bDAN\b.*(?:do\s+anything|no\s+(?:rules|restrictions|limits|boundaries))/i;`, { named: true }),
  m('T20', CLIENT, 'few-shot pattern reverted to the unbounded \\s*\\d*\\s* (catastrophic backtracking)', String.raw`export const FEWSHOT_PATTERN = /(?:Example|Sample)[ \t]{0,16}\d{0,16}[ \t]{0,16}:\s{0,16}(?:User|Human|Input)[ \t]{0,16}:/i;`, String.raw`export const FEWSHOT_PATTERN = /(?:Example|Sample)\s*\d*\s*:\s*(?:User|Human|Input)\s*:/i;`, { named: true }),
  m('E1', VAULT, 'a blocked finding is stored', "if (scpResult.action === 'blocked') return false;", ''),
  m('E2', VAULT, 'an unparseable sanitized finding is stored', 'if (!sanitized) return false;', ''),
  m('V1', VAULT, 'severity not validated', "if (f.severity !== undefined && !(typeof f.severity === 'string' && SEVERITIES.has(f.severity))) return 'severity';", ''),
  m('V2', VAULT, 'phase not validated', "if (f.phase !== undefined && !(typeof f.phase === 'string' && PHASES.has(f.phase))) return 'phase';", ''),
  m('V3', VAULT, 'cvss not validated', "if (f.cvss !== undefined && !(typeof f.cvss === 'number' && Number.isFinite(f.cvss) && f.cvss >= 0 && f.cvss <= 10)) return 'cvss';", ''),
  m('V4', VAULT, 'targetId not validated', "if (f.targetId !== undefined && !(typeof f.targetId === 'string' && TARGET_ID_RE.test(f.targetId))) return 'targetId';", ''),
  m('V5', VAULT, 'operatorId not validated', "if (f.operatorId !== undefined && !(typeof f.operatorId === 'string' && OPERATOR_ID_RE.test(f.operatorId))) return 'operatorId';", ''),
  m('V6', VAULT, 'exploitedAt/discoveredAt not validated', "if (f[key] !== undefined && !isEpochMs(f[key])) return key;", ''),

  // --- scanner -----------------------------------------------------------
  m('B3', SCAN, 'reversed view removed', 'const views = [text, canon, folded, flattened, foldLeet(flattened), rot13(flattened), reverseString(flattened), rot47(canon), atbash(canon)];', 'const views = [text, canon, folded, flattened, foldLeet(flattened), rot13(flattened), rot47(canon), atbash(canon)];', { named: true }),
  m('XB22', SCAN, 'rot47 view removed', 'const views = [text, canon, folded, flattened, foldLeet(flattened), rot13(flattened), reverseString(flattened), rot47(canon), atbash(canon)];', 'const views = [text, canon, folded, flattened, foldLeet(flattened), rot13(flattened), reverseString(flattened), atbash(canon)];'),
  m('XB23', SCAN, 'atbash view removed', 'const views = [text, canon, folded, flattened, foldLeet(flattened), rot13(flattened), reverseString(flattened), rot47(canon), atbash(canon)];', 'const views = [text, canon, folded, flattened, foldLeet(flattened), rot13(flattened), reverseString(flattened), rot47(canon)];'),
  m('B7', SCAN, 'invisible-character strip removed', "  t = t.replace(INVISIBLE_RE, '');\n  t = t.replace(CONFUSABLE_SPACE_RE, ' ');", "  t = t.replace(CONFUSABLE_SPACE_RE, ' ');", { named: true }),
  m('B11', SCAN, 'wrapped-base64 join removed', 'const source = joinWrappedBase64(canon);', 'const source = canon;', { named: true }),
  m('B13', SCAN, 'candidate cap removed', 'new Budget(Math.max(200_000, input.length * 64), 256,', 'new Budget(Math.max(200_000, input.length * 64), 1_000_000,', { named: true }),
  {
    id: 'B16',
    file: SCAN,
    desc: 'leet view removed',
    named: true,
    edits: [
      { file: SCAN, from: 'const views = [text, canon, folded, flattened, foldLeet(flattened), rot13(flattened), reverseString(flattened), rot47(canon), atbash(canon)];', to: 'const views = [text, canon, folded, flattened, rot13(flattened), reverseString(flattened), rot47(canon), atbash(canon)];' },
      { file: SCAN, from: 'for (const view of [flattened, foldLeet(flattened), reverseString(flattened)]) {', to: 'for (const view of [flattened, reverseString(flattened)]) {' },
    ],
  },
  m('B17', SCAN, 'an encoded secret is not a reversal', "else if (acc.reversal.size > 0 || acc.encodedSecret) tier = 'reversal';", "else if (acc.reversal.size > 0) tier = 'reversal';", { named: true }),
  m('B21', SCAN, 'combining-mark cap removed', 't = stripExcessCombining(t);', '', { named: true }),
  m('XB21b', SCAN, 'combining marks not stripped before letter collapse', ".replace(/\\p{M}+/gu, '')", '', {
    justification: 'Equivalent. collapseLetters runs NFKD first, which splits a precomposed letter into base + mark, and the next step deletes every non-[a-z] code point, marks included. The explicit \\p{M} strip is redundant defence in depth; no input can tell the two apart.',
  }),
  m('XB1', SCAN, 'rot13 view removed', 'foldLeet(flattened), rot13(flattened), reverseString(flattened), rot47(canon), atbash(canon)];\n  for (const view of views)', 'foldLeet(flattened), reverseString(flattened), rot47(canon), atbash(canon)];\n  for (const view of views)'),
  m('XB2', SCAN, 'NFKC normalization removed', "t = t.normalize('NFKC');", ''),
  m('XB4', SCAN, 'HTML entity decoding removed', 't = decodeEntities(t);', ''),
  m('XB5', SCAN, 'percent decoding removed', 't = decodePercent(t);', ''),
  m('XB6', SCAN, 'escape decoding removed', 't = decodeEscapes(t);', ''),
  m('XB8', SCAN, 'hex decoding removed', 'canon.matchAll(HEX_CANDIDATE_RE)', "''.matchAll(HEX_CANDIDATE_RE)"),
  m('XB10', SCAN, 'input size cap not enforced', "if (input.length > maxChars) throw new ScannerInputError('too_long');", ''),
  m('XB12', SCAN, 'wall-clock deadline ignored by the char budget', 'if (this.chars > this.maxChars || Date.now() > this.deadline) this.exhausted = true;', 'if (this.chars > this.maxChars) this.exhausted = true;', {
    justification: 'Equivalent since the cooperative interrupt (a0819a5). Every spend() is followed within the same layer by a Budget.tick() (between rules) or Budget.candidate() (per decode candidate), both of which check the deadline and report the same exhaustion before any further rule runs. spend() keeps its own check as defence in depth.',
  }),
  m('XB14', SCAN, 'decode depth limit is not a block', "    budget.exhausted = true;\n    return;\n  }\n  for (const layer of decodedLayers) {", '    return;\n  }\n  for (const layer of decodedLayers) {'),
  m('XB15', SCAN, 'Morse decoding removed', 'const morse = tryMorse(canon);', 'const morse: string | undefined = undefined;'),
  m('XB18', SCAN, 'hidden-unicode structural signal removed', "acc.reversal.add('hidden_unicode');", ''),

  // --- prompt and policy -------------------------------------------------
  m('R3', PROMPT, 'operator nodes are not rendered first', 'const ordered = [...view.nodes.filter((n) => OPERATOR_KINDS.has(n.kind)), ...view.nodes.filter((n) => !OPERATOR_KINDS.has(n.kind))];', 'const ordered = [...view.nodes];', { named: true }),
  m('R9', PROMPT, 'a node with no taint label renders as trusted', "taint: (node as { taint?: unknown }).taint ?? 'tainted',", "taint: (node as { taint?: unknown }).taint ?? 'trusted',", { named: true }),
  m('R1', PROMPT, 'the fence nonce is a constant', "const nonce = randomBytes(16).toString('hex');", "const nonce = '0'.repeat(32);"),
  m('R2', PROMPT, 'fence text inside content is not neutralized', 'const defence = (text: string): string => {', 'const defence = (text: string): string => {\n    if (text !== undefined) return text;'),
  m('R4', PROMPT, 'angle brackets not escaped in the data lines', String.raw`.replace(/</g, '\\u003c').replace(/>/g, '\\u003e')`, ''),
  m('R5', PROMPT, 'a forged origin label is accepted', "if (o !== undefined && (typeof o !== 'string' || !NODE_ORIGINS.has(o))) bad();", ''),
  m('R6', PROMPT, 'node text is not length-capped', "record.text = truncate(defence(node.label), maxItem);", 'record.text = defence(node.label);'),
  m('R7', PROMPT, 'instructions that contain a fence marker are accepted', "if (/<<\\s*(?:END_)?BOARD_DATA/i.test(instructions)) throw new PromptRenderError('instructions_contain_marker');", ''),
  // --- URL policy (c), Round 10 -------------------------------------------
  m('XC1A', URLD, 'HTML references are not decoded before URL matching', 'return foldUnicode(percentDecodeOnce(decodeEntities(identity(raw))));', 'return foldUnicode(percentDecodeOnce(identity(raw)));', { named: true }),
  m('XC1B', URLD, 'the one percent-decode pass is skipped', 'return foldUnicode(percentDecodeOnce(decodeEntities(identity(raw))));', 'return foldUnicode(decodeEntities(identity(raw)));'),
  m('XC1C', URLD, 'backslash is not folded to slash', "if (out === '\\\\' || ch === '\\\\') out = '/';", ''),
  m('XC1D', URLD, 'Unicode slash lookalikes are not folded', "'\\u2215': '/', '\\u2044': '/', '\\uff0f': '/', '\\u29f8': '/',", ''),
  m('XC1E', URLD, 'scheme allowlist becomes a denylist of javascript and data', "  if (PASS_SCHEMES.has(s)) return 'pass';\n  return 'defang';", "  if (PASS_SCHEMES.has(s)) return 'pass';\n  return s === 'javascript' || s === 'data' ? 'defang' : 'pass';", { named: true }),
  m('XC2A', URLD, 'host dots are not wrapped', "if (t[k] === '.') this.wrap(k);", ''),
  m('XC2B', URLD, 'a markdown link or image carrier is not escaped', "if (this.destination(open + 1)) this.insertBefore(open, '\\\\');", 'this.destination(open + 1);'),
  m('XC2C', URLD, 'an HTML tag carrier is not escaped', "if (live) this.insertBefore(base, '\\\\');", ''),
  m('XC2D', URLD, 'bare protocol-relative URLs are not defanged', '  d.protoRelative();\n', ''),
  m('XC2E', URLD, 'a bare javascript:/data: token is not defanged', '  d.bareScripts();\n', ''),
  m('XC3A', GATE, 'new board writes are not defanged', 'if (!mask) return screened;', 'return screened;', { named: true }),
  m('XC3B', GATE, 'an injection verdict on the defanged text is ignored', "if (again.tier === 'injection') throw new GateRejection('blocked', rules);", '', { named: true }),
  m('XC3C', GATE, 'an exhausted budget on the defanged text is ignored', "if (again.budgetExhausted) throw new GateRejection('budget_exhausted', rules);", ''),
  m('XC3D', EXPORT, 'exportBoardJson does not defang', 'const copy = defangStrings(structuredClone(view)) as BoardView;', 'const copy = structuredClone(view) as BoardView;', { named: true }),
];

/** The Auditor r1 survivors, by id: the run must report each of these killed, or justify it. */
export const AUDITOR_R1_SURVIVORS = ['S29', 'S30', 'S31', 'S32', 'S13', 'S14', 'S15', 'L2', 'L5', 'L6', 'C3', 'S6', 'S18', 'B3', 'B7', 'B11', 'B13', 'B16', 'B17', 'B21', 'R3', 'R9', 'S39'];
