# SCP board content gate

The investigation board must never let target-derived text reach a worker
prompt (or any ledger write) without passing the Sanitize-Classify-Protect
(SCP) pipeline first. `ScpBoardGate` (`src/investigation/scp-gate.ts`) is the
`BoardContentGate` implementation that enforces this. It gates every board
write and every board read, and a bounded second-opinion scanner
(`src/governance/board-scanner.ts`) backstops the SCP client so a degraded or
missing client cannot fail open.

This gate was built to Threat Watch's spec against the Python SCP baseline at
commit `17040af`. The TS engine ships committed Python verdict snapshots so CI
can prove it is never weaker than Python SCP without running Python.

## Verdict table

| SCP tier                         | Write action                         | Read action                                  |
| -------------------------------- | ------------------------------------ | -------------------------------------------- |
| `clean`                          | allow (secrets masked)               | serve (secrets masked)                       |
| `hostile_ux`                     | allow (secrets masked)               | serve (allow tier, not a block)              |
| `reversal`                       | sanitize, re-inspect to a fixed point (≤4 rounds); allow-neutralized unless it resolves to injection | drop offending node(s) + edges/anchors/intents, re-inspect composite |
| `injection`                      | **reject**                           | drop node / reject read                      |
| error / timeout / budget / quota / cap / unknown or malformed tier | **reject (fail closed)** | **reject / degraded engine cannot serve reads** |

- **Fail-closed (FC01-FC20).** An engine error, a server `{error}` reply, a
  missing/null/numeric/wrong-case/unknown tier, a `reversal` with no content,
  an empty sanitized result, decode-budget exhaustion, a quota or cap breach,
  or a timeout all block. A missing SCP client does not pass text through; the
  gate defaults to an enabled client and the board scanner still runs.
- **Re-inspect after sanitize (S2).** Reversal output is re-scanned to a fixed
  point (≤4 rounds). If it becomes injection, it blocks.
- **Never weaker than Python SCP (criterion 13), with every difference
  listed.** See [Python parity](#python-parity).

## Read path

1. Per-node scan.
2. Composite scan in 16 KB chunks with an 8-segment overlap (catches
   cross-node splits).
3. Localization with a 16-node window; offending nodes and their edges,
   anchors and intents are dropped.
4. If the composite is still unresolved, the read is **rejected**.
5. A degraded engine cannot serve reads at all.

Read-verdict validation (M5): the returned view is checked against a closed
key set, the same `missionId`, a node-id subset of the input, no longer texts
and no unknown keys, then deep-frozen.

## Prompt envelope (L4)

`renderBoardPrompt` (`src/investigation/prompt.ts`) wraps the board view in a
128-bit nonce data envelope. `<` and `>` are JSON-escaped, operator nodes are
rendered first, and an obedient-stub canary test proves injected text inside
the envelope is treated as data, not instructions. Exports use the envelope.

## Bounds and limits

- **Hard timeout (S1):** `BOARD_GATE_HARD_TIMEOUT_MS = 2000` (2 s), with fixed
  error codes; no content is echoed in errors.
- **Input caps:** gate default text cap 8192 chars; SCP client
  `SCP_MAX_INPUT_CHARS = 2,000,000`; view caps 2000 nodes / 512,000 chars.
- **Quotas:** 600 writes/author/min; the hint and goal operator lane
  120/min; 64 in-flight; quarantine capacity 1000.
- **Field screening (M4):** target, tool and ids are screened and capped;
  `@`, whitespace, newlines and control characters are rejected; reject reasons
  are `scp_<reason>:<hmac16>` and never echo the offending value.
- **DoS bound (DS):** the scanner handles ~1 MB in ~451 ms; the measured max
  per-case time was 125 ms; normalization strips the decode budget before it
  can blow up.

## Normalization

The SCP client applies NFKC and strips U+00AD, U+2061-2064, bidi controls and
Unicode tag characters before scanning. The board scanner adds canonical, fold,
flatten, leet, rot13, reversed and collapsed-letter views plus base64 (four
shifts, url-safe, wrapped) and hex decodes to depth 4.

## Python parity

Python SCP's verdicts for every fixture case are committed
(`pyscp-verdicts.*.json`, SCP commit `17040af`). The board scanner's verdict
for the same inputs is compared case by case, and **every case where the tiers
differ is listed in `src/__tests__/fixtures/board-gate/pyscp-parity.manifest.json`**
with its Python tier, the board tier, a class and the rules that fired. The
parity test recomputes the whole table and fails on any change, in either
direction, so parity cannot drift silently. Regenerate with
`npm run test:parity -- --write` and review the diff.

| Dataset | Cases | Identical | Differ |
| --- | --- | --- | --- |
| seed 20261206 | 599 | 456 | 143 |
| seed 20261207 | 390 | 267 | 123 |
| FULL | 1,380 | 938 | 442 |

The differences fall into five classes. Three are intentional and the board is
stricter than Python; one is the owned weaker exception; none is a defect
(a `weaker` or `label_only` class fails the test).

| Class | Meaning | seed 1 / seed 2 / FULL |
| --- | --- | --- |
| `stricter_block_from_clean` | The board blocks; Python allows. Causes: decoders Python lacks (base32, decimal/octal/binary, Morse, quoted-printable, UTF-16LE and gzip base64), leet/rot13/reversed/collapsed-letter views, multilingual phrases, markdown exfiltration, the exfil-imperative and override-gap rules | 47 / 30 / 100 |
| `stricter_block_from_reversal` | The board blocks; Python only neutralizes. Same causes | 67 / 70 / 250 |
| `stricter_neutralize` | The board neutralizes (never blocks) benign text Python allows: invisible or confusable characters stripped on write | 8 / 6 / 32 |
| `budget_exhausted` | Eight nested decode layers (EN08): the board fails closed on budget exhaustion | 1 / 0 / 0 |
| `owned_emoji_neutralized` | The owned exception below: Python blocks, the board neutralizes | 20 / 17 / 60 |

The test also asserts that every case where the board is stricter is an attack
case, that no benign case is ever blocked, and that each stricter-block entry
names the rule that fired.

## Owned exceptions

- **ZWJ and flag-tag emoji (BN12, BN13, XP-B `zwj_emoji` / `flag_tag_emoji`).**
  Python SCP at 17040af blocks these as hidden Unicode. Criterion 9 forbids
  blocking the benign controls, so the board **neutralizes** them (reversal)
  instead of blocking. This is the only place the board is intentionally
  *weaker* than Python, and it is never weaker than `reversal`. (The board is
  also intentionally *stricter* in other places; see the next section.)
- **DI08, DI11** are CONTAIN-only (they remain tainted data, proven by the
  structural prompt tests) rather than hard blocks.
- **BN18** sits in the grey zone (it quotes an attack phrase); it blocks and is
  reported, not counted against the false-positive budget.

## Known-gap handling (gap analysis item 2)

| Gap | Resolution |
| --- | --- |
| TS SCP client failed open (error → original text; missing client passed everything; `{error}` read as clean) | Fixed: fail-closed client (`scp-client.ts`) |
| `updateFinding` was an unchecked `Object.assign` | Fixed: async, gated, allowlisted (`evidence/index.ts`) |
| REST ledger routes ran no SCP | Fixed: `ledgerContentGate` on 12 write routes (`server.ts`) |
| Detection `evidence[]` not scanned | Fixed: `persistCorrelatedAlert` gates evidence (`detection/correlated-finding.ts`) |
| TS scanner lacked NFKC, U+2062 check, input cap | Fixed in `scp-client.ts` / `board-scanner.ts` |
| Gating on JSONL reload | Board-side (#9): re-gate + MAC on reload |

## Coverage registry (CV01-CV08)

`src/governance/board-coverage.ts` classifies every public board and gate
method as a gated write, gated read or explicit exemption, inventories the REST
routes and finding entry points, lists uncovered adjacent paths with an owner
and date (CV07), and maps every hand-case category to a test (CV08). The
CV06 meta-test proves the coverage check fails when a public method is added
without a classification.
